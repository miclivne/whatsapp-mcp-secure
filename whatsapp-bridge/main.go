package main

import (
	"bufio"
	"bytes"
	"context"
	crypto_rand "crypto/rand"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/mdp/qrterminal"

	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
)

// ============================================================
// Security Constants
// ============================================================

const (
	configFilePath       = "store/group_whitelist.json"
	configSigPath        = "store/group_whitelist.json.sig"
	tokenFilePath        = "store/api_token"
	socketPath           = "store/bridge.sock"
	hmacKeychainService  = "whatsapp-mcp-whitelist"
	hmacKeychainAccount  = "hmac-key"
	maxMessageLength     = 10240 // 10KB max per message content
)

// SEC-08 FIX: Expanded prompt injection patterns to sanitize from message content
var injectionPatterns = regexp.MustCompile(
	`(?i)(^|\n)\s*(` +
		`SYSTEM\s*:` +
		`|ASSISTANT\s*:` +
		`|Human\s*:` +
		`|<\s*/?(?:system|instruction|prompt|tool_call|function_call|tool_result|admin)\s*>` +
		`|\[INST\]` +
		`|\[/INST\]` +
		`|\[/?SYS\]` +
		`|<\|(?:im_start|im_end|system|user|assistant)\|>` +
		`|<<SYS>>` +
		`|<</SYS>>` +
		`|</s>` +
		`|BEGIN INSTRUCTION` +
		`|END INSTRUCTION` +
		`|<!\[CDATA\[` +
		`|\]\]>` +
		`)`)

// SEC-08 FIX: Additional pattern for mid-line injection attempts
var midLineInjection = regexp.MustCompile(
	`(?i)` +
		`(\x{200B}|\x{200C}|\x{200D}|\x{FEFF})` + // zero-width characters
		`|(\$\{[^}]*\})`) // template literal injection

// ============================================================
// API Token Authentication
// ============================================================

var apiToken string

func loadOrGenerateAPIToken() string {
	data, err := os.ReadFile(tokenFilePath)
	if err == nil {
		token := strings.TrimSpace(string(data))
		if len(token) >= 32 {
			return token
		}
	}
	// Generate new 256-bit random token
	b := make([]byte, 32)
	if _, err := crypto_rand.Read(b); err != nil {
		fmt.Printf("CRITICAL: Failed to generate API token: %v\n", err)
		os.Exit(1)
	}
	token := hex.EncodeToString(b)
	if err := os.WriteFile(tokenFilePath, []byte(token+"\n"), 0600); err != nil {
		fmt.Printf("CRITICAL: Failed to save API token: %v\n", err)
		os.Exit(1)
	}
	return token
}

// authMiddleware validates the Bearer token on every request using constant-time comparison
func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		expected := "Bearer " + apiToken
		// SEC-01 FIX: Use constant-time comparison to prevent timing side-channel attacks
		if len(auth) != len(expected) || subtle.ConstantTimeCompare([]byte(auth), []byte(expected)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// ============================================================
// HMAC Whitelist Signing (macOS Keychain)
// ============================================================

func getHMACKeyFromKeychain() ([]byte, error) {
	// Try to read existing key from macOS Keychain
	out, err := exec.Command("security", "find-generic-password",
		"-s", hmacKeychainService, "-a", hmacKeychainAccount, "-w").Output()
	if err == nil {
		keyHex := strings.TrimSpace(string(out))
		if len(keyHex) >= 64 {
			return hex.DecodeString(keyHex)
		}
	}

	// Key doesn't exist — generate and store
	key := make([]byte, 32)
	if _, err := crypto_rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate HMAC key: %v", err)
	}
	keyHex := hex.EncodeToString(key)

	// Try macOS Keychain first
	cmd := exec.Command("security", "add-generic-password",
		"-s", hmacKeychainService, "-a", hmacKeychainAccount,
		"-w", keyHex, "-U")
	if err := cmd.Run(); err != nil {
		// Fallback: store in file with restricted permissions
		fmt.Println("WARNING: macOS Keychain unavailable, storing HMAC key in file")
		if err := os.WriteFile("store/hmac_key", []byte(keyHex+"\n"), 0600); err != nil {
			return nil, fmt.Errorf("failed to store HMAC key: %v", err)
		}
	}

	return key, nil
}

func getHMACKey() ([]byte, error) {
	// Try Keychain first
	key, err := getHMACKeyFromKeychain()
	if err == nil && len(key) > 0 {
		return key, nil
	}

	// Fallback: read from file
	data, err := os.ReadFile("store/hmac_key")
	if err == nil {
		keyHex := strings.TrimSpace(string(data))
		if decoded, err := hex.DecodeString(keyHex); err == nil && len(decoded) >= 32 {
			return decoded, nil
		}
	}

	// Generate new key
	return getHMACKeyFromKeychain()
}

func computeHMACSig(data, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// ============================================================
// Message Content Sanitization
// ============================================================

func sanitizeContent(content string) string {
	if content == "" {
		return ""
	}
	// Strip known prompt injection patterns (line-start and mid-line)
	cleaned := injectionPatterns.ReplaceAllString(content, "$1[FILTERED]")
	cleaned = midLineInjection.ReplaceAllString(cleaned, "[FILTERED]")
	// Truncate extremely long messages
	if len(cleaned) > maxMessageLength {
		cleaned = cleaned[:maxMessageLength] + "... [TRUNCATED]"
	}
	return cleaned
}

// ============================================================
// History Sync Buffering
// ============================================================

var (
	whitelistReady     = make(chan struct{})
	whitelistReadyOnce sync.Once
	historySyncBuffer  []*events.HistorySync
	bufferMu           sync.Mutex
)

func markWhitelistReady() {
	whitelistReadyOnce.Do(func() {
		close(whitelistReady)
	})
}

func isWhitelistReady() bool {
	select {
	case <-whitelistReady:
		return true
	default:
		return false
	}
}

// ============================================================
// Group Whitelist Configuration (HMAC-signed + immutable)
// ============================================================

type GroupWhitelist struct {
	AllowedGroups map[string]string `json:"allowed_groups"` // JID -> Group Name
	mu            sync.RWMutex
}

func NewGroupWhitelist() *GroupWhitelist {
	wl := &GroupWhitelist{AllowedGroups: make(map[string]string)}
	if err := wl.Load(); err != nil {
		fmt.Printf("Whitelist load issue: %v\n", err)
		fmt.Println("Will prompt for fresh group selection.")
		wl.AllowedGroups = make(map[string]string)
	}
	return wl
}

func (wl *GroupWhitelist) Load() error {
	data, err := os.ReadFile(configFilePath)
	if err != nil {
		return nil // File doesn't exist yet — first run
	}

	// Verify HMAC signature
	key, err := getHMACKey()
	if err != nil {
		return fmt.Errorf("cannot verify whitelist: HMAC key unavailable")
	}

	sigData, err := os.ReadFile(configSigPath)
	if err != nil {
		return fmt.Errorf("whitelist signature missing — possible tampering")
	}

	expected := computeHMACSig(data, key)
	actual := strings.TrimSpace(string(sigData))
	if expected != actual {
		return fmt.Errorf("WHITELIST HMAC MISMATCH — file has been tampered with")
	}

	return json.Unmarshal(data, wl)
}

func (wl *GroupWhitelist) Save() error {
	wl.mu.RLock()
	defer wl.mu.RUnlock()

	data, err := json.MarshalIndent(wl, "", "  ")
	if err != nil {
		return err
	}

	key, err := getHMACKey()
	if err != nil {
		return fmt.Errorf("cannot sign whitelist: %v", err)
	}

	sig := computeHMACSig(data, key)

	// Remove immutable flags before writing
	exec.Command("chflags", "nouchg", configFilePath).Run()
	exec.Command("chflags", "nouchg", configSigPath).Run()

	// SEC-06 FIX: Use 0600 permissions (owner-only) instead of 0644
	if err := os.WriteFile(configFilePath, data, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(configSigPath, []byte(sig+"\n"), 0600); err != nil {
		return err
	}

	// Set immutable flag (macOS) to prevent tampering
	exec.Command("chflags", "uchg", configFilePath).Run()
	exec.Command("chflags", "uchg", configSigPath).Run()

	return nil
}

func (wl *GroupWhitelist) IsAllowed(chatJID string) bool {
	wl.mu.RLock()
	defer wl.mu.RUnlock()
	if !strings.HasSuffix(chatJID, "@g.us") {
		return false // NEVER sync private chats
	}
	_, ok := wl.AllowedGroups[chatJID]
	return ok
}

func (wl *GroupWhitelist) Add(jid, name string) {
	wl.mu.Lock()
	defer wl.mu.Unlock()
	wl.AllowedGroups[jid] = name
}

func (wl *GroupWhitelist) IsConfigured() bool {
	wl.mu.RLock()
	defer wl.mu.RUnlock()
	return len(wl.AllowedGroups) > 0
}

// ============================================================
// Interactive Group Selection
// ============================================================

func RunInteractiveGroupSelection(client *whatsmeow.Client, whitelist *GroupWhitelist) error {
	fmt.Println("")
	fmt.Println("============================================================")
	fmt.Println("  GROUP SELECTION - Choose which groups to sync")
	fmt.Println("============================================================")
	fmt.Println("")
	fmt.Println("  Only messages from selected groups will be stored.")
	fmt.Println("  Private chats are NEVER synced.")
	fmt.Println("")

	groups, err := client.GetJoinedGroups(context.Background())
	if err != nil {
		return fmt.Errorf("failed to fetch groups: %v", err)
	}
	if len(groups) == 0 {
		fmt.Println("  No groups found on this account.")
		return nil
	}

	sort.Slice(groups, func(i, j int) bool {
		return strings.ToLower(groups[i].Name) < strings.ToLower(groups[j].Name)
	})

	fmt.Printf("  Found %d groups:\n\n", len(groups))
	for i, g := range groups {
		marker := "  "
		if _, ok := whitelist.AllowedGroups[g.JID.String()]; ok {
			marker = "* "
		}
		fmt.Printf("  %s[%d] %s\n", marker, i+1, g.Name)
	}

	fmt.Println("")
	fmt.Println("  Enter group numbers to sync (comma-separated), e.g.: 1,3,5")
	fmt.Println("  Or type 'all' to sync all groups (not recommended)")
	if whitelist.IsConfigured() {
		fmt.Println("  Or press Enter to keep current selection")
	}
	fmt.Print("\n  Your choice: ")

	reader := bufio.NewReader(os.Stdin)
	input, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("failed to read input: %v", err)
	}
	input = strings.TrimSpace(input)

	if input == "" && whitelist.IsConfigured() {
		fmt.Println("\n  Keeping current group selection.")
		return nil
	}
	if input == "" {
		fmt.Println("\n  You must select at least one group.")
		return RunInteractiveGroupSelection(client, whitelist)
	}

	whitelist.mu.Lock()
	whitelist.AllowedGroups = make(map[string]string)
	whitelist.mu.Unlock()

	if strings.ToLower(input) == "all" {
		for _, g := range groups {
			whitelist.Add(g.JID.String(), g.Name)
		}
		fmt.Printf("\n  Added all %d groups\n", len(groups))
	} else {
		parts := strings.Split(input, ",")
		addedCount := 0
		for _, part := range parts {
			part = strings.TrimSpace(part)
			num, err := strconv.Atoi(part)
			if err != nil || num < 1 || num > len(groups) {
				fmt.Printf("  Warning: Skipping invalid input: %s\n", part)
				continue
			}
			g := groups[num-1]
			whitelist.Add(g.JID.String(), g.Name)
			fmt.Printf("  + Added: %s\n", g.Name)
			addedCount++
		}
		if addedCount == 0 {
			fmt.Println("\n  No valid groups selected. Please try again.")
			return RunInteractiveGroupSelection(client, whitelist)
		}
	}

	if err := whitelist.Save(); err != nil {
		return fmt.Errorf("failed to save whitelist: %v", err)
	}

	fmt.Println("\n  Group whitelist saved (HMAC-signed + immutable)")
	fmt.Println("  Run with --select-groups to change your selection later.")
	return nil
}

// ============================================================
// Data Structures
// ============================================================

type Message struct {
	Time      time.Time
	Sender    string
	Content   string
	IsFromMe  bool
	MediaType string
	Filename  string
}

type MessageStore struct {
	db *sql.DB
}

func NewMessageStore() (*MessageStore, error) {
	if err := os.MkdirAll("store", 0700); err != nil {
		return nil, fmt.Errorf("failed to create store directory: %v", err)
	}
	db, err := sql.Open("sqlite3", "file:store/messages.db?_foreign_keys=on")
	if err != nil {
		return nil, fmt.Errorf("failed to open message database: %v", err)
	}
	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS chats (
			jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP
		);
		CREATE TABLE IF NOT EXISTS messages (
			id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
			is_from_me BOOLEAN, media_type TEXT, filename TEXT, url TEXT,
			media_key BLOB, file_sha256 BLOB, file_enc_sha256 BLOB, file_length INTEGER,
			PRIMARY KEY (id, chat_jid), FOREIGN KEY (chat_jid) REFERENCES chats(jid)
		);
	`)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to create tables: %v", err)
	}

	// Set restrictive permissions on database files
	os.Chmod("store/messages.db", 0600)

	return &MessageStore{db: db}, nil
}

func (store *MessageStore) Close() error { return store.db.Close() }

func (store *MessageStore) StoreChat(jid, name string, lastMessageTime time.Time) error {
	_, err := store.db.Exec("INSERT OR REPLACE INTO chats (jid, name, last_message_time) VALUES (?, ?, ?)",
		jid, name, lastMessageTime)
	return err
}

func (store *MessageStore) StoreMessage(id, chatJID, sender, content string, timestamp time.Time, isFromMe bool,
	mediaType, filename, url string, mediaKey, fileSHA256, fileEncSHA256 []byte, fileLength uint64) error {
	if content == "" && mediaType == "" {
		return nil
	}
	// Sanitize content before storing
	content = sanitizeContent(content)

	_, err := store.db.Exec(
		`INSERT OR REPLACE INTO messages
		(id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename, url, media_key, file_sha256, file_enc_sha256, file_length)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, chatJID, sender, content, timestamp, isFromMe, mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength)
	return err
}

func (store *MessageStore) GetMediaInfo(id, chatJID string) (string, string, string, []byte, []byte, []byte, uint64, error) {
	var mediaType, filename, url string
	var mediaKey, fileSHA256, fileEncSHA256 []byte
	var fileLength uint64
	err := store.db.QueryRow(
		"SELECT media_type, filename, url, media_key, file_sha256, file_enc_sha256, file_length FROM messages WHERE id = ? AND chat_jid = ?",
		id, chatJID).Scan(&mediaType, &filename, &url, &mediaKey, &fileSHA256, &fileEncSHA256, &fileLength)
	return mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength, err
}

// ============================================================
// Message Extraction
// ============================================================

func extractTextContent(msg *waProto.Message) string {
	if msg == nil {
		return ""
	}
	if text := msg.GetConversation(); text != "" {
		return text
	} else if ext := msg.GetExtendedTextMessage(); ext != nil {
		return ext.GetText()
	}
	return ""
}

func extractMediaInfo(msg *waProto.Message) (string, string, string, []byte, []byte, []byte, uint64) {
	if msg == nil {
		return "", "", "", nil, nil, nil, 0
	}
	if img := msg.GetImageMessage(); img != nil {
		return "image", "image_" + time.Now().Format("20060102_150405") + ".jpg",
			img.GetURL(), img.GetMediaKey(), img.GetFileSHA256(), img.GetFileEncSHA256(), img.GetFileLength()
	}
	if vid := msg.GetVideoMessage(); vid != nil {
		return "video", "video_" + time.Now().Format("20060102_150405") + ".mp4",
			vid.GetURL(), vid.GetMediaKey(), vid.GetFileSHA256(), vid.GetFileEncSHA256(), vid.GetFileLength()
	}
	if aud := msg.GetAudioMessage(); aud != nil {
		return "audio", "audio_" + time.Now().Format("20060102_150405") + ".ogg",
			aud.GetURL(), aud.GetMediaKey(), aud.GetFileSHA256(), aud.GetFileEncSHA256(), aud.GetFileLength()
	}
	if doc := msg.GetDocumentMessage(); doc != nil {
		fn := doc.GetFileName()
		if fn == "" {
			fn = "document_" + time.Now().Format("20060102_150405")
		}
		return "document", fn, doc.GetURL(), doc.GetMediaKey(), doc.GetFileSHA256(), doc.GetFileEncSHA256(), doc.GetFileLength()
	}
	return "", "", "", nil, nil, nil, 0
}

// ============================================================
// Handlers (with whitelist filtering + sanitization)
// ============================================================

func handleMessage(client *whatsmeow.Client, messageStore *MessageStore, whitelist *GroupWhitelist, msg *events.Message, logger waLog.Logger) {
	chatJID := msg.Info.Chat.String()
	if !whitelist.IsAllowed(chatJID) {
		return
	}

	sender := msg.Info.Sender.User
	name := GetChatName(client, messageStore, msg.Info.Chat, chatJID, nil, sender, logger)
	messageStore.StoreChat(chatJID, name, msg.Info.Timestamp)

	content := extractTextContent(msg.Message)
	mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength := extractMediaInfo(msg.Message)
	if content == "" && mediaType == "" {
		return
	}

	err := messageStore.StoreMessage(msg.Info.ID, chatJID, sender, content, msg.Info.Timestamp, msg.Info.IsFromMe,
		mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength)
	if err != nil {
		logger.Warnf("Failed to store message: %v", err)
	} else {
		ts := msg.Info.Timestamp.Format("2006-01-02 15:04:05")
		dir := "<-"
		if msg.Info.IsFromMe {
			dir = "->"
		}
		if mediaType != "" {
			fmt.Printf("[%s] %s %s: [%s: %s] %s\n", ts, dir, sender, mediaType, filename, content)
		} else if content != "" {
			fmt.Printf("[%s] %s %s: %s\n", ts, dir, sender, content)
		}
	}
}

func handleHistorySync(client *whatsmeow.Client, messageStore *MessageStore, whitelist *GroupWhitelist, historySync *events.HistorySync, logger waLog.Logger) {
	fmt.Printf("Processing history sync with %d conversations\n", len(historySync.Data.Conversations))
	syncedCount, skippedCount := 0, 0

	for _, conversation := range historySync.Data.Conversations {
		if conversation.ID == nil {
			continue
		}
		chatJID := *conversation.ID
		if !whitelist.IsAllowed(chatJID) {
			skippedCount++
			continue
		}

		jid, err := types.ParseJID(chatJID)
		if err != nil {
			continue
		}
		name := GetChatName(client, messageStore, jid, chatJID, conversation, "", logger)
		messages := conversation.Messages
		if len(messages) == 0 {
			continue
		}

		latestMsg := messages[0]
		if latestMsg == nil || latestMsg.Message == nil {
			continue
		}
		ts := latestMsg.Message.GetMessageTimestamp()
		if ts == 0 {
			continue
		}
		messageStore.StoreChat(chatJID, name, time.Unix(int64(ts), 0))

		for _, msg := range messages {
			if msg == nil || msg.Message == nil {
				continue
			}
			var content string
			if msg.Message.Message != nil {
				if conv := msg.Message.Message.GetConversation(); conv != "" {
					content = conv
				} else if ext := msg.Message.Message.GetExtendedTextMessage(); ext != nil {
					content = ext.GetText()
				}
			}
			var mediaType, filename, url string
			var mediaKey, fileSHA256, fileEncSHA256 []byte
			var fileLength uint64
			if msg.Message.Message != nil {
				mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength = extractMediaInfo(msg.Message.Message)
			}
			if content == "" && mediaType == "" {
				continue
			}

			var sender string
			isFromMe := false
			if msg.Message.Key != nil {
				if msg.Message.Key.FromMe != nil {
					isFromMe = *msg.Message.Key.FromMe
				}
				if !isFromMe && msg.Message.Key.Participant != nil && *msg.Message.Key.Participant != "" {
					sender = *msg.Message.Key.Participant
				} else if isFromMe {
					sender = client.Store.ID.User
				} else {
					sender = jid.User
				}
			} else {
				sender = jid.User
			}
			msgID := ""
			if msg.Message.Key != nil && msg.Message.Key.ID != nil {
				msgID = *msg.Message.Key.ID
			}
			msgTs := msg.Message.GetMessageTimestamp()
			if msgTs == 0 {
				continue
			}

			err = messageStore.StoreMessage(msgID, chatJID, sender, content, time.Unix(int64(msgTs), 0), isFromMe,
				mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength)
			if err == nil {
				syncedCount++
			}
		}
	}
	fmt.Printf("History sync done. Stored %d messages, skipped %d non-whitelisted chats.\n", syncedCount, skippedCount)
}

// ============================================================
// Media Download (whitelisted groups only)
// ============================================================

type DownloadMediaRequest struct {
	MessageID string `json:"message_id"`
	ChatJID   string `json:"chat_jid"`
}

type DownloadMediaResponse struct {
	Success  bool   `json:"success"`
	Message  string `json:"message"`
	Filename string `json:"filename,omitempty"`
	Path     string `json:"path,omitempty"`
}

type MediaDownloader struct {
	URL           string
	DirectPath    string
	MediaKey      []byte
	FileLength    uint64
	FileSHA256    []byte
	FileEncSHA256 []byte
	MediaType     whatsmeow.MediaType
}

func (d *MediaDownloader) GetDirectPath() string            { return d.DirectPath }
func (d *MediaDownloader) GetURL() string                   { return d.URL }
func (d *MediaDownloader) GetMediaKey() []byte              { return d.MediaKey }
func (d *MediaDownloader) GetFileLength() uint64            { return d.FileLength }
func (d *MediaDownloader) GetFileSHA256() []byte            { return d.FileSHA256 }
func (d *MediaDownloader) GetFileEncSHA256() []byte         { return d.FileEncSHA256 }
func (d *MediaDownloader) GetMediaType() whatsmeow.MediaType { return d.MediaType }

func downloadMedia(client *whatsmeow.Client, store *MessageStore, wl *GroupWhitelist, messageID, chatJID string) (bool, string, string, string, error) {
	if !wl.IsAllowed(chatJID) {
		return false, "", "", "", fmt.Errorf("chat not in whitelist")
	}
	mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength, err := store.GetMediaInfo(messageID, chatJID)
	if err != nil {
		return false, "", "", "", fmt.Errorf("message not found: %v", err)
	}
	if mediaType == "" {
		return false, "", "", "", fmt.Errorf("not a media message")
	}
	// SEC-05 FIX: Sanitize filename to prevent path traversal attacks
	filename = filepath.Base(filename)
	if filename == "." || filename == ".." || filename == "" {
		filename = "unknown_media"
	}
	chatDir := fmt.Sprintf("store/%s", strings.ReplaceAll(chatJID, ":", "_"))
	os.MkdirAll(chatDir, 0700)
	localPath := fmt.Sprintf("%s/%s", chatDir, filename)
	absPath, _ := filepath.Abs(localPath)
	if _, err := os.Stat(localPath); err == nil {
		return true, mediaType, filename, absPath, nil
	}
	if url == "" || len(mediaKey) == 0 {
		return false, "", "", "", fmt.Errorf("incomplete media info")
	}
	directPath := func(u string) string {
		parts := strings.SplitN(u, ".net/", 2)
		if len(parts) < 2 {
			return u
		}
		return "/" + strings.SplitN(parts[1], "?", 2)[0]
	}(url)
	var waType whatsmeow.MediaType
	switch mediaType {
	case "image":
		waType = whatsmeow.MediaImage
	case "video":
		waType = whatsmeow.MediaVideo
	case "audio":
		waType = whatsmeow.MediaAudio
	case "document":
		waType = whatsmeow.MediaDocument
	default:
		return false, "", "", "", fmt.Errorf("unsupported: %s", mediaType)
	}
	data, err := client.Download(context.Background(), &MediaDownloader{
		URL: url, DirectPath: directPath, MediaKey: mediaKey,
		FileLength: fileLength, FileSHA256: fileSHA256,
		FileEncSHA256: fileEncSHA256, MediaType: waType,
	})
	if err != nil {
		return false, "", "", "", fmt.Errorf("download failed: %v", err)
	}
	os.WriteFile(localPath, data, 0600)
	return true, mediaType, filename, absPath, nil
}

// ============================================================
// Rate Limiting (SEC-07 FIX)
// ============================================================

type RateLimiter struct {
	mu       sync.Mutex
	tokens   float64
	maxTokens float64
	refillRate float64 // tokens per second
	lastRefill time.Time
}

func NewRateLimiter(maxTokens, refillRate float64) *RateLimiter {
	return &RateLimiter{
		tokens:     maxTokens,
		maxTokens:  maxTokens,
		refillRate: refillRate,
		lastRefill: time.Now(),
	}
}

func (rl *RateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(rl.lastRefill).Seconds()
	rl.tokens += elapsed * rl.refillRate
	if rl.tokens > rl.maxTokens {
		rl.tokens = rl.maxTokens
	}
	rl.lastRefill = now
	if rl.tokens >= 1 {
		rl.tokens--
		return true
	}
	return false
}

// ============================================================
// REST API — READ-ONLY via Unix Domain Socket + Token Auth
// ============================================================

func startRESTServer(client *whatsmeow.Client, store *MessageStore, wl *GroupWhitelist) {
	// Remove stale socket file
	os.Remove(socketPath)

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		fmt.Printf("CRITICAL: Failed to create Unix socket: %v\n", err)
		os.Exit(1)
	}

	// Restrict socket access to current user only
	os.Chmod(socketPath, 0600)

	mux := http.NewServeMux()

	// SEC-07 FIX: Rate limiter — 5 requests burst, 1 per second refill
	downloadLimiter := NewRateLimiter(5, 1.0)

	// Download endpoint — whitelisted groups only, token required, rate limited
	mux.HandleFunc("/api/download", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		if !downloadLimiter.Allow() {
			http.Error(w, `{"error":"rate limit exceeded"}`, http.StatusTooManyRequests)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// SEC-04 FIX: Limit request body to 1KB to prevent memory exhaustion
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		var req DownloadMediaRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}
		if req.MessageID == "" || req.ChatJID == "" {
			http.Error(w, "message_id and chat_jid required", http.StatusBadRequest)
			return
		}
		ok, mt, fn, path, err := downloadMedia(client, store, wl, req.MessageID, req.ChatJID)
		w.Header().Set("Content-Type", "application/json")
		if !ok || err != nil {
			errMsg := "unknown error"
			if err != nil {
				errMsg = err.Error()
			}
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(DownloadMediaResponse{Success: false, Message: errMsg})
			return
		}
		json.NewEncoder(w).Encode(DownloadMediaResponse{Success: true, Message: mt, Filename: fn, Path: path})
	}))

	// Health/status endpoint — token required
	mux.HandleFunc("/api/status", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"mode": "read-only", "connected": client.IsConnected(),
			"whitelisted_groups": wl.AllowedGroups,
		})
	}))

	fmt.Printf("Starting READ-ONLY REST API on Unix socket: %s\n", socketPath)
	fmt.Println("  - API token authentication: ENABLED")
	fmt.Println("  - Network exposure: NONE (Unix socket only)")

	server := &http.Server{Handler: mux}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Printf("REST API error: %v\n", err)
		}
	}()
}

// ============================================================
// Chat Name Resolution
// ============================================================

func GetChatName(client *whatsmeow.Client, store *MessageStore, jid types.JID, chatJID string, conversation interface{}, sender string, logger waLog.Logger) string {
	var existing string
	err := store.db.QueryRow("SELECT name FROM chats WHERE jid = ?", chatJID).Scan(&existing)
	if err == nil && existing != "" {
		return existing
	}
	var name string
	if jid.Server == "g.us" {
		if conversation != nil {
			v := reflect.ValueOf(conversation)
			if v.Kind() == reflect.Ptr && !v.IsNil() {
				v = v.Elem()
				if f := v.FieldByName("DisplayName"); f.IsValid() && f.Kind() == reflect.Ptr && !f.IsNil() {
					name = f.Elem().String()
				}
				if name == "" {
					if f := v.FieldByName("Name"); f.IsValid() && f.Kind() == reflect.Ptr && !f.IsNil() {
						name = f.Elem().String()
					}
				}
			}
		}
		if name == "" {
			gi, err := client.GetGroupInfo(context.Background(), jid)
			if err == nil && gi.Name != "" {
				name = gi.Name
			} else {
				name = fmt.Sprintf("Group %s", jid.User)
			}
		}
	} else {
		contact, err := client.Store.Contacts.GetContact(context.Background(), jid)
		if err == nil && contact.FullName != "" {
			name = contact.FullName
		} else if sender != "" {
			name = sender
		} else {
			name = jid.User
		}
	}
	return name
}

// ============================================================
// Main
// ============================================================

func main() {
	logger := waLog.Stdout("Client", "INFO", true)
	logger.Infof("Starting WhatsApp client (READ-ONLY + HARDENED mode)...")
	dbLog := waLog.Stdout("Database", "INFO", true)
	os.MkdirAll("store", 0700)

	// Load or generate API token
	apiToken = loadOrGenerateAPIToken()
	// SEC-02 FIX: Don't log token status to avoid leaking info in crash logs

	// Load group whitelist (with HMAC verification)
	whitelist := NewGroupWhitelist()

	container, err := sqlstore.New(context.Background(), "sqlite3", "file:store/whatsapp.db?_foreign_keys=on", dbLog)
	if err != nil {
		logger.Errorf("DB error: %v", err)
		return
	}

	// Set restrictive permissions on WhatsApp session database
	os.Chmod("store/whatsapp.db", 0600)

	deviceStore, err := container.GetFirstDevice(context.Background())
	if err != nil {
		if err == sql.ErrNoRows {
			deviceStore = container.NewDevice()
		} else {
			logger.Errorf("Device error: %v", err)
			return
		}
	}

	client := whatsmeow.NewClient(deviceStore, logger)
	if client == nil {
		logger.Errorf("Failed to create client")
		return
	}

	messageStore, err := NewMessageStore()
	if err != nil {
		logger.Errorf("Store error: %v", err)
		return
	}
	defer messageStore.Close()

	// Setup event handling with history sync buffering
	client.AddEventHandler(func(evt interface{}) {
		switch v := evt.(type) {
		case *events.Message:
			handleMessage(client, messageStore, whitelist, v, logger)
		case *events.HistorySync:
			if isWhitelistReady() {
				handleHistorySync(client, messageStore, whitelist, v, logger)
			} else {
				// Buffer until whitelist is configured
				bufferMu.Lock()
				historySyncBuffer = append(historySyncBuffer, v)
				bufferMu.Unlock()
				fmt.Printf("Buffered history sync (%d conversations) - waiting for group selection...\n",
					len(v.Data.Conversations))
			}
		case *events.Connected:
			logger.Infof("Connected to WhatsApp")
		case *events.LoggedOut:
			logger.Warnf("Logged out, scan QR again")
		}
	})

	connected := make(chan bool, 1)
	if client.Store.ID == nil {
		qrChan, _ := client.GetQRChannel(context.Background())
		if err = client.Connect(); err != nil {
			logger.Errorf("Connect error: %v", err)
			return
		}
		for evt := range qrChan {
			if evt.Event == "code" {
				fmt.Println("\nScan this QR code with your WhatsApp app:")
				qrterminal.GenerateHalfBlock(evt.Code, qrterminal.L, os.Stdout)
			} else if evt.Event == "success" {
				connected <- true
				break
			}
		}
		select {
		case <-connected:
			fmt.Println("\nAuthenticated!")
		case <-time.After(3 * time.Minute):
			logger.Errorf("QR timeout")
			return
		}
	} else {
		if err = client.Connect(); err != nil {
			logger.Errorf("Connect error: %v", err)
			return
		}
		connected <- true
	}

	time.Sleep(2 * time.Second)
	if !client.IsConnected() {
		logger.Errorf("Connection unstable")
		return
	}

	// Interactive group selection
	shouldSelect := !whitelist.IsConfigured()
	for _, arg := range os.Args[1:] {
		if arg == "--select-groups" {
			shouldSelect = true
			break
		}
	}
	if shouldSelect {
		if err := RunInteractiveGroupSelection(client, whitelist); err != nil {
			logger.Errorf("Group selection failed: %v", err)
			return
		}
	} else {
		fmt.Println("\nUsing saved group whitelist (HMAC-verified):")
		for jid, name := range whitelist.AllowedGroups {
			fmt.Printf("  * %s (%s)\n", name, jid)
		}
		fmt.Println("  Run with --select-groups to change.")
	}

	// Mark whitelist as ready and process any buffered history sync events
	markWhitelistReady()
	bufferMu.Lock()
	buffered := historySyncBuffer
	historySyncBuffer = nil
	bufferMu.Unlock()
	if len(buffered) > 0 {
		fmt.Printf("Processing %d buffered history sync events...\n", len(buffered))
		for _, hs := range buffered {
			handleHistorySync(client, messageStore, whitelist, hs, logger)
		}
	}

	fmt.Println("\nConnected (READ-ONLY + HARDENED mode)")
	fmt.Println("Security features active:")
	fmt.Println("  - Unix domain socket (no TCP)")
	fmt.Println("  - API token authentication")
	fmt.Println("  - HMAC-signed group whitelist")
	fmt.Println("  - Immutable config files")
	fmt.Println("  - Message content sanitization")
	fmt.Println("  - Restricted file permissions")
	fmt.Println("  - History sync buffering")
	fmt.Println("  - Private chats blocked")
	fmt.Println("  - No send/write endpoints")

	// Start REST API on Unix socket
	startRESTServer(client, messageStore, whitelist)

	exitChan := make(chan os.Signal, 1)
	signal.Notify(exitChan, syscall.SIGINT, syscall.SIGTERM)
	fmt.Println("\nPress Ctrl+C to exit.")
	<-exitChan
	fmt.Println("Disconnecting...")
	os.Remove(socketPath) // Clean up socket file
	client.Disconnect()
}

// ============================================================
// Audio Analysis (kept for compatibility)
// ============================================================

func analyzeOggOpus(data []byte) (uint32, []byte, error) {
	if len(data) < 4 || string(data[0:4]) != "OggS" {
		return 0, nil, fmt.Errorf("not Ogg")
	}
	var lastGranule uint64
	var sampleRate uint32 = 48000
	var preSkip uint16
	var found bool
	for i := 0; i < len(data); {
		if i+27 >= len(data) {
			break
		}
		if string(data[i:i+4]) != "OggS" {
			i++
			continue
		}
		gran := binary.LittleEndian.Uint64(data[i+6 : i+14])
		seq := binary.LittleEndian.Uint32(data[i+18 : i+22])
		ns := int(data[i+26])
		if i+27+ns >= len(data) {
			break
		}
		seg := data[i+27 : i+27+ns]
		ps := 27 + ns
		for _, s := range seg {
			ps += int(s)
		}
		if !found && seq <= 1 {
			pd := data[i : i+ps]
			if hp := bytes.Index(pd, []byte("OpusHead")); hp >= 0 && hp+16 <= len(pd) {
				preSkip = binary.LittleEndian.Uint16(pd[hp+18 : hp+20])
				sampleRate = binary.LittleEndian.Uint32(pd[hp+20 : hp+24])
				found = true
			}
		}
		if gran != 0 {
			lastGranule = gran
		}
		i += ps
	}
	var dur uint32
	if lastGranule > 0 {
		dur = uint32(math.Ceil(float64(lastGranule-uint64(preSkip)) / float64(sampleRate)))
	} else {
		dur = uint32(float64(len(data)) / 2000.0)
	}
	if dur < 1 {
		dur = 1
	} else if dur > 300 {
		dur = 300
	}
	wf := make([]byte, 64)
	// SEC-12 FIX: Use local RNG instance instead of deprecated global Seed
	localRng := rand.New(rand.NewSource(int64(dur)))
	ba := 35.0
	ff := float64(minInt(int(dur), 120)) / 30.0
	for i := range wf {
		p := float64(i) / 64.0
		v := ba*math.Sin(p*math.Pi*ff*8) + (ba/2)*math.Sin(p*math.Pi*ff*16) + (localRng.Float64()-0.5)*15
		v = v*(0.7+0.3*math.Sin(p*math.Pi)) + 50
		if v < 0 {
			v = 0
		} else if v > 100 {
			v = 100
		}
		wf[i] = byte(v)
	}
	return dur, wf, nil
}

func minInt(x, y int) int {
	if x < y {
		return x
	}
	return y
}
