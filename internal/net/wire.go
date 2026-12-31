package p2pnet

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	dcrypto "github.com/telcoray/descord/internal/crypto"
)

const (
	MaxFrameBytes = 1024 * 1024
	// Application-level delivery confirmation bytes sent after receiver persists/handles a frame.
	AckOK     byte = 0x06
	AckReject byte = 0x15 // the packet can never be accepted: do not resend it
	AckRetry  byte = 0x11 // temporary problem on the receiver: resend later
)

var (
	ErrFrameTooLarge = errors.New("frame exceeds maximum size")
	// ErrRejected marks a packet the receiver can never accept. Handlers wrap it to
	// answer AckReject, and SendPacket returns it when the peer answered that way.
	ErrRejected = errors.New("packet rejected by peer")
)

// IsPermanentSendError reports whether resending the same packet is pointless.
func IsPermanentSendError(err error) bool {
	return errors.Is(err, ErrRejected) || errors.Is(err, ErrFrameTooLarge)
}

type WirePacket struct {
	Sealed          *dcrypto.SealedEnvelope    `json:"sealed,omitempty"`
	Legacy          *dcrypto.EncryptedEnvelope `json:"legacy,omitempty"`
	GroupEpochShare *dcrypto.EncryptedEnvelope `json:"group_epoch_share,omitempty"`
	GroupMessage    *dcrypto.GroupMessage      `json:"group_message,omitempty"`
	CoverChaff      string                     `json:"cover_chaff,omitempty"`
}

type PrivacyTransportConfig struct {
	TorEnabled               bool
	TorSOCKS5Addr            string
	PacketPadBytes           int
	JitterMinMs              uint64
	JitterMaxMs              uint64
	CoverTrafficIntervalSecs *uint64
	SendTypingIndicators     bool
	SendReadReceipts         bool
	BroadcastOnlinePresence  bool
}

func LocalDirectConfig() PrivacyTransportConfig {
	return PrivacyTransportConfig{
		TorEnabled:     false,
		TorSOCKS5Addr:  "127.0.0.1:9050",
		PacketPadBytes: 512,
	}
}

func ApplyTimingJitter(minMs, maxMs uint64) {
	if maxMs == 0 || maxMs < minMs {
		return
	}
	delay := minMs
	if maxMs > minMs {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(maxMs-minMs+1)))
		if err == nil {
			delay += n.Uint64()
		}
	}
	if delay > 0 {
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}
}

func GenerateCoverChaff(padBytes int) string {
	if padBytes <= 0 {
		padBytes = 512
	}
	buf := make([]byte, padBytes)
	_, _ = rand.Read(buf)
	return base64.StdEncoding.EncodeToString(buf)
}

func WriteFramedPacket(w io.Writer, pkt *WirePacket) error {
	payload, err := json.Marshal(pkt)
	if err != nil {
		return err
	}
	if len(payload) > MaxFrameBytes {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(payload))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func ReadFramedPacket(r io.Reader) (*WirePacket, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(hdr[:]))
	if length <= 0 || length > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	var pkt WirePacket
	if err := json.Unmarshal(payload, &pkt); err != nil {
		return nil, err
	}
	return &pkt, nil
}
