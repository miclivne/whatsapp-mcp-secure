"""
WhatsApp MCP Server - READ-ONLY + Hardened Mode
=================================================
Security features:
  - 9 read tools (8 read/search + 1 download_media)
  - 0 send/write tools
  - download_media only works for whitelisted groups
  - Communicates with Go bridge via Unix domain socket + API token
"""
from typing import List, Dict, Any, Optional
from mcp.server.fastmcp import FastMCP
from whatsapp import (
    search_contacts as wa_search_contacts,
    list_messages as wa_list_messages,
    list_chats as wa_list_chats,
    get_chat as wa_get_chat,
    get_direct_chat_by_contact as wa_get_direct_chat,
    get_contact_chats as wa_get_contact_chats,
    get_last_interaction as wa_get_last_interaction,
    get_message_context as wa_get_message_context,
    download_media as wa_download_media,
)

mcp = FastMCP("whatsapp-readonly")


@mcp.tool()
def search_contacts(query: str) -> List[Dict[str, Any]]:
    """Search WhatsApp contacts by name or phone number."""
    return wa_search_contacts(query)


@mcp.tool()
def list_messages(
    after: Optional[str] = None,
    before: Optional[str] = None,
    sender_phone_number: Optional[str] = None,
    chat_jid: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_context: bool = True,
    context_before: int = 1,
    context_after: int = 1
) -> List[Dict[str, Any]]:
    """Get WhatsApp messages matching criteria with optional context."""
    return wa_list_messages(
        after=after, before=before,
        sender_phone_number=sender_phone_number,
        chat_jid=chat_jid, query=query,
        limit=limit, page=page,
        include_context=include_context,
        context_before=context_before,
        context_after=context_after
    )


@mcp.tool()
def list_chats(
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_last_message: bool = True,
    sort_by: str = "last_active"
) -> List[Dict[str, Any]]:
    """Get WhatsApp chats matching criteria."""
    return wa_list_chats(
        query=query, limit=limit, page=page,
        include_last_message=include_last_message,
        sort_by=sort_by
    )


@mcp.tool()
def get_chat(chat_jid: str, include_last_message: bool = True) -> Dict[str, Any]:
    """Get WhatsApp chat metadata by JID."""
    return wa_get_chat(chat_jid, include_last_message)


@mcp.tool()
def get_direct_chat_by_contact(sender_phone_number: str) -> Dict[str, Any]:
    """Get WhatsApp chat by phone number."""
    return wa_get_direct_chat(sender_phone_number)


@mcp.tool()
def get_contact_chats(jid: str, limit: int = 20, page: int = 0) -> List[Dict[str, Any]]:
    """Get all chats involving a contact."""
    return wa_get_contact_chats(jid, limit, page)


@mcp.tool()
def get_last_interaction(jid: str) -> str:
    """Get most recent message with a contact."""
    return wa_get_last_interaction(jid)


@mcp.tool()
def get_message_context(message_id: str, before: int = 5, after: int = 5) -> Dict[str, Any]:
    """Get context around a specific message."""
    return wa_get_message_context(message_id, before, after)


@mcp.tool()
def download_media(message_id: str, chat_jid: str) -> str:
    """Download media (images, videos, documents) from a WhatsApp message.

    This tool downloads media files from messages in whitelisted groups only.
    The download request is authenticated and goes through the Go bridge
    via a secure Unix domain socket.

    Args:
        message_id: The ID of the message containing the media
        chat_jid: The JID of the chat the message belongs to
    """
    return wa_download_media(message_id, chat_jid)


if __name__ == "__main__":
    mcp.run(transport='stdio')
