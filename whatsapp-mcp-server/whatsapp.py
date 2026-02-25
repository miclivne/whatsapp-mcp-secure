"""
WhatsApp MCP - READ-ONLY Data Layer (Hardened)
================================================
Security features:
  - SQLite read-only mode (?mode=ro)
  - No send/write functions
  - download_media via Unix domain socket + API token auth
  - No direct network exposure
"""
import sqlite3
import socket
import http.client
import json
import logging
from datetime import datetime
from dataclasses import dataclass
from typing import Optional, List
import os.path

# SEC-10 FIX: Log errors to file instead of exposing to MCP client
logging.basicConfig(
    filename=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'whatsapp-bridge', 'store', 'mcp_errors.log'),
    level=logging.ERROR,
    format='%(asctime)s %(levelname)s %(message)s'
)

# Path to the SQLite messages database (read-only access)
MESSAGES_DB_PATH = os.environ.get('WHATSAPP_DB_PATH',
    os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'whatsapp-bridge', 'store', 'messages.db'))

# Path to the Unix domain socket for the Go bridge
BRIDGE_SOCKET_PATH = os.environ.get('WHATSAPP_SOCKET_PATH',
    os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'whatsapp-bridge', 'store', 'bridge.sock'))

# Path to the API token file
API_TOKEN_PATH = os.environ.get('WHATSAPP_TOKEN_PATH',
    os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'whatsapp-bridge', 'store', 'api_token'))


def _get_api_token() -> str:
    """Read the API token from the token file."""
    try:
        with open(API_TOKEN_PATH, 'r') as f:
            return f.read().strip()
    except (FileNotFoundError, PermissionError) as e:
        print(f"Warning: Could not read API token: {e}")
        return ""


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP connection over Unix domain socket."""
    def __init__(self, socket_path: str):
        super().__init__("localhost")
        self.socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # SEC-11 FIX: 10-second timeout to prevent indefinite blocking
        self.sock.settimeout(10)
        self.sock.connect(self.socket_path)


def _connect_readonly():
    """Open a read-only connection to the messages database."""
    return sqlite3.connect(f"file:{MESSAGES_DB_PATH}?mode=ro", uri=True)


def _escape_like(s: str) -> str:
    """SEC-03 FIX: Escape SQL LIKE wildcard characters to prevent injection."""
    return s.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


@dataclass
class Message:
    timestamp: datetime
    sender: str
    content: str
    is_from_me: bool
    chat_jid: str
    id: str
    chat_name: Optional[str] = None
    media_type: Optional[str] = None


@dataclass
class Chat:
    jid: str
    name: Optional[str]
    last_message_time: Optional[datetime]
    last_message: Optional[str] = None
    last_sender: Optional[str] = None
    last_is_from_me: Optional[bool] = None

    @property
    def is_group(self) -> bool:
        return self.jid.endswith("@g.us")


@dataclass
class Contact:
    phone_number: str
    name: Optional[str]
    jid: str


@dataclass
class MessageContext:
    message: Message
    before: List[Message]
    after: List[Message]


def get_sender_name(jid: str) -> str:
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        c.execute("SELECT name FROM chats WHERE jid = ? LIMIT 1", (jid,))
        r = c.fetchone()
        if not r:
            p = jid.split('@')[0] if '@' in jid else jid
            c.execute("SELECT name FROM chats WHERE jid LIKE ? ESCAPE '\\' LIMIT 1", (f"%{_escape_like(p)}%",))
            r = c.fetchone()
        return r[0] if r and r[0] else jid
    except Exception:
        return jid
    finally:
        if 'conn' in locals():
            conn.close()


def format_message(m: Message, show_chat_info: bool = True) -> str:
    o = f"[{m.timestamp:%Y-%m-%d %H:%M:%S}] "
    if show_chat_info and m.chat_name:
        o = f"[{m.timestamp:%Y-%m-%d %H:%M:%S}] Chat: {m.chat_name} "
    prefix = f"[{m.media_type} - ID: {m.id} - Chat: {m.chat_jid}] " if m.media_type else ""
    name = get_sender_name(m.sender) if not m.is_from_me else "Me"
    return o + f"From: {name}: {prefix}{m.content}\n"


def format_messages_list(msgs: List[Message], show_chat_info: bool = True) -> str:
    return "".join(format_message(m, show_chat_info) for m in msgs) if msgs else "No messages."


def list_messages(after=None, before=None, sender_phone_number=None, chat_jid=None,
                  query=None, limit=20, page=0, include_context=True, context_before=1, context_after=1):
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        q = ["SELECT messages.timestamp, messages.sender, chats.name, messages.content, "
             "messages.is_from_me, chats.jid, messages.id, messages.media_type "
             "FROM messages JOIN chats ON messages.chat_jid = chats.jid"]
        w, p = [], []
        if after:
            after = datetime.fromisoformat(after)
            w.append("messages.timestamp > ?")
            p.append(after)
        if before:
            before = datetime.fromisoformat(before)
            w.append("messages.timestamp < ?")
            p.append(before)
        if sender_phone_number:
            w.append("messages.sender = ?")
            p.append(sender_phone_number)
        if chat_jid:
            w.append("messages.chat_jid = ?")
            p.append(chat_jid)
        if query:
            w.append("LOWER(messages.content) LIKE LOWER(?) ESCAPE '\\'")
            p.append(f"%{_escape_like(query)}%")
        if w:
            q.append("WHERE " + " AND ".join(w))
        q.append("ORDER BY messages.timestamp DESC LIMIT ? OFFSET ?")
        p.extend([limit, page * limit])
        c.execute(" ".join(q), tuple(p))
        result = [Message(timestamp=datetime.fromisoformat(m[0]), sender=m[1], chat_name=m[2],
                          content=m[3], is_from_me=m[4], chat_jid=m[5], id=m[6], media_type=m[7])
                  for m in c.fetchall()]
        if include_context and result:
            ctx = []
            for msg in result:
                mc = get_message_context(msg.id, context_before, context_after)
                ctx.extend(mc.before)
                ctx.append(mc.message)
                ctx.extend(mc.after)
            return format_messages_list(ctx)
        return format_messages_list(result)
    except sqlite3.Error as e:
        logging.error("Database error", exc_info=True)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def get_message_context(message_id: str, before: int = 5, after: int = 5) -> MessageContext:
    conn = _connect_readonly()
    c = conn.cursor()
    try:
        c.execute(
            "SELECT messages.timestamp, messages.sender, chats.name, messages.content, "
            "messages.is_from_me, chats.jid, messages.id, messages.chat_jid, messages.media_type "
            "FROM messages JOIN chats ON messages.chat_jid = chats.jid WHERE messages.id = ?",
            (message_id,))
        d = c.fetchone()
        if not d:
            raise ValueError(f"Message {message_id} not found")
        target = Message(timestamp=datetime.fromisoformat(d[0]), sender=d[1], chat_name=d[2],
                         content=d[3], is_from_me=d[4], chat_jid=d[5], id=d[6], media_type=d[8])
        c.execute(
            "SELECT messages.timestamp, messages.sender, chats.name, messages.content, "
            "messages.is_from_me, chats.jid, messages.id, messages.media_type "
            "FROM messages JOIN chats ON messages.chat_jid = chats.jid "
            "WHERE messages.chat_jid = ? AND messages.timestamp < ? "
            "ORDER BY messages.timestamp DESC LIMIT ?",
            (d[7], d[0], before))
        bm = [Message(timestamp=datetime.fromisoformat(m[0]), sender=m[1], chat_name=m[2],
                       content=m[3], is_from_me=m[4], chat_jid=m[5], id=m[6], media_type=m[7])
              for m in c.fetchall()]
        c.execute(
            "SELECT messages.timestamp, messages.sender, chats.name, messages.content, "
            "messages.is_from_me, chats.jid, messages.id, messages.media_type "
            "FROM messages JOIN chats ON messages.chat_jid = chats.jid "
            "WHERE messages.chat_jid = ? AND messages.timestamp > ? "
            "ORDER BY messages.timestamp ASC LIMIT ?",
            (d[7], d[0], after))
        am = [Message(timestamp=datetime.fromisoformat(m[0]), sender=m[1], chat_name=m[2],
                       content=m[3], is_from_me=m[4], chat_jid=m[5], id=m[6], media_type=m[7])
              for m in c.fetchall()]
        return MessageContext(message=target, before=bm, after=am)
    finally:
        conn.close()


def list_chats(query=None, limit=20, page=0, include_last_message=True, sort_by="last_active"):
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        q = ["SELECT chats.jid, chats.name, chats.last_message_time, "
             "messages.content, messages.sender, messages.is_from_me FROM chats"]
        if include_last_message:
            q.append("LEFT JOIN messages ON chats.jid = messages.chat_jid "
                     "AND chats.last_message_time = messages.timestamp")
        w, p = [], []
        if query:
            w.append("(LOWER(chats.name) LIKE LOWER(?) ESCAPE '\\' OR chats.jid LIKE ? ESCAPE '\\')")
            p.extend([f"%{_escape_like(query)}%"] * 2)
        if w:
            q.append("WHERE " + " AND ".join(w))
        q.append(f"ORDER BY {'chats.last_message_time DESC' if sort_by == 'last_active' else 'chats.name'}")
        q.append("LIMIT ? OFFSET ?")
        p.extend([limit, page * limit])
        c.execute(" ".join(q), tuple(p))
        return [Chat(jid=r[0], name=r[1],
                     last_message_time=datetime.fromisoformat(r[2]) if r[2] else None,
                     last_message=r[3], last_sender=r[4], last_is_from_me=r[5])
                for r in c.fetchall()]
    except sqlite3.Error as e:
        logging.error("Database error", exc_info=True)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def search_contacts(query: str) -> List[Contact]:
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        p = f"%{_escape_like(query)}%"
        c.execute(
            "SELECT DISTINCT jid, name FROM chats "
            "WHERE (LOWER(name) LIKE LOWER(?) ESCAPE '\\' OR LOWER(jid) LIKE LOWER(?) ESCAPE '\\') "
            "AND jid NOT LIKE '%@g.us' ORDER BY name LIMIT 50",
            (p, p))
        return [Contact(phone_number=r[0].split('@')[0], name=r[1], jid=r[0])
                for r in c.fetchall()]
    except sqlite3.Error as e:
        logging.error("Database error", exc_info=True)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def get_contact_chats(jid: str, limit: int = 20, page: int = 0) -> List[Chat]:
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        c.execute(
            "SELECT DISTINCT c.jid, c.name, c.last_message_time, m.content, m.sender, m.is_from_me "
            "FROM chats c JOIN messages m ON c.jid = m.chat_jid "
            "WHERE m.sender = ? OR c.jid = ? "
            "ORDER BY c.last_message_time DESC LIMIT ? OFFSET ?",
            (jid, jid, limit, page * limit))
        return [Chat(jid=r[0], name=r[1],
                     last_message_time=datetime.fromisoformat(r[2]) if r[2] else None,
                     last_message=r[3], last_sender=r[4], last_is_from_me=r[5])
                for r in c.fetchall()]
    except sqlite3.Error as e:
        logging.error("Database error", exc_info=True)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def get_last_interaction(jid: str) -> Optional[str]:
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        c.execute(
            "SELECT m.timestamp, m.sender, c.name, m.content, m.is_from_me, c.jid, m.id, m.media_type "
            "FROM messages m JOIN chats c ON m.chat_jid = c.jid "
            "WHERE m.sender = ? OR c.jid = ? "
            "ORDER BY m.timestamp DESC LIMIT 1",
            (jid, jid))
        d = c.fetchone()
        if not d:
            return None
        return format_message(Message(
            timestamp=datetime.fromisoformat(d[0]), sender=d[1], chat_name=d[2],
            content=d[3], is_from_me=d[4], chat_jid=d[5], id=d[6], media_type=d[7]))
    except sqlite3.Error as e:
        logging.error("Database error", exc_info=True)
        return None
    finally:
        if 'conn' in locals():
            conn.close()


def get_chat(chat_jid: str, include_last_message: bool = True) -> Optional[Chat]:
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        q = "SELECT c.jid, c.name, c.last_message_time, m.content, m.sender, m.is_from_me FROM chats c"
        if include_last_message:
            q += (" LEFT JOIN messages m ON c.jid = m.chat_jid "
                  "AND c.last_message_time = m.timestamp")
        q += " WHERE c.jid = ?"
        c.execute(q, (chat_jid,))
        r = c.fetchone()
        if not r:
            return None
        return Chat(jid=r[0], name=r[1],
                    last_message_time=datetime.fromisoformat(r[2]) if r[2] else None,
                    last_message=r[3], last_sender=r[4], last_is_from_me=r[5])
    except sqlite3.Error as e:
        logging.error("Database error", exc_info=True)
        return None
    finally:
        if 'conn' in locals():
            conn.close()


def get_direct_chat_by_contact(phone: str) -> Optional[Chat]:
    try:
        conn = _connect_readonly()
        c = conn.cursor()
        c.execute(
            "SELECT c.jid, c.name, c.last_message_time, m.content, m.sender, m.is_from_me "
            "FROM chats c LEFT JOIN messages m ON c.jid = m.chat_jid "
            "AND c.last_message_time = m.timestamp "
            "WHERE c.jid LIKE ? ESCAPE '\\' AND c.jid NOT LIKE '%@g.us' LIMIT 1",
            (f"%{_escape_like(phone)}%",))
        r = c.fetchone()
        if not r:
            return None
        return Chat(jid=r[0], name=r[1],
                    last_message_time=datetime.fromisoformat(r[2]) if r[2] else None,
                    last_message=r[3], last_sender=r[4], last_is_from_me=r[5])
    except sqlite3.Error as e:
        logging.error("Database error", exc_info=True)
        return None
    finally:
        if 'conn' in locals():
            conn.close()


def download_media(message_id: str, chat_jid: str) -> str:
    """Download media from a message via the Go bridge Unix socket.

    This connects to the Go bridge over a Unix domain socket with API token
    authentication. The bridge will only serve media from whitelisted groups.
    """
    token = _get_api_token()
    if not token:
        return "Error: API token not found. Is the bridge running?"

    try:
        conn = UnixHTTPConnection(BRIDGE_SOCKET_PATH)
        body = json.dumps({"message_id": message_id, "chat_jid": chat_jid})
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}"
        }
        conn.request("POST", "/api/download", body=body, headers=headers)
        response = conn.getresponse()
        data = json.loads(response.read().decode())

        if not data.get("success"):
            return f"Download failed: {data.get('message', 'Unknown error')}"

        return (f"Media downloaded successfully.\n"
                f"Type: {data.get('message', 'unknown')}\n"
                f"File: {data.get('filename', 'unknown')}\n"
                f"Path: {data.get('path', 'unknown')}")
    except FileNotFoundError:
        return "Error: Bridge socket not found. Is the WhatsApp bridge running?"
    except ConnectionRefusedError:
        return "Error: Bridge connection refused. Is the WhatsApp bridge running?"
    except Exception as e:
        return f"Error downloading media: {e}"
