// Package ipc is the local API between juistd and the CLI: its wire types,
// their codec and the client. The daemon serves it.
package ipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"

	"github.com/nning/juist/trust/enroll"
	"github.com/nning/juist/types"
)

// Limits on an IPC message. A request is a verb and at most a batch of records;
// a response may carry the whole log.
const (
	// MaxRequest caps one encoded request, which any local user can send.
	MaxRequest = 8 << 20

	// MaxResponse caps one encoded response.
	MaxResponse = 256 << 20

	// MaxRecords caps the records one inform request may carry.
	MaxRecords = 256

	// maxInvite bounds the invite text a join request carries.
	maxInvite = 1024

	maxNestedLevels = 6
	// maxMapPairs must exceed the fields of the largest struct, Status:
	// a struct travels as a map with a key per field.
	maxMapPairs = 96
)

// A Command is an IPC verb. Numbers are permanent; 0 is invalid.
type Command uint8

const (
	cmdInvalid Command = 0

	// CmdStatus asks what state the daemon is in. Any local user may ask.
	CmdStatus Command = 1

	// CmdInform hands the daemon log records to apply and gossip.
	CmdInform Command = 2

	// 3 was bootstrap, retired; it is never reused.

	// CmdLog asks for the active chain, anchor first.
	CmdLog Command = 4

	// CmdSelf asks for this device's public keys and proposed name.
	CmdSelf Command = 5

	// CmdCreate creates a network from a fully signed genesis record that
	// admits this device.
	CmdCreate Command = 6

	// CmdJoin redeems an invite. The daemon streams [Event]s while it runs.
	CmdJoin Command = 7

	// CmdRotate stages new keys for this device and returns the rotation
	// record, signed by the device where it must be.
	CmdRotate Command = 8

	// CmdUnstage abandons staged keys the log does not name.
	CmdUnstage Command = 9

	// CmdSetOperator sets which local user may operate the daemon.
	CmdSetOperator Command = 10

	// CmdInvite offers an invite and runs its sessions, streaming [Event]s.
	// It is a conversation: the caller answers an admission event with
	// [CmdInviteReply] requests on the same connection, since the admin
	// keys that sign the admission are on the caller's side.
	CmdInvite Command = 11

	// CmdInviteReply answers a running [CmdInvite]. It is never a call of
	// its own.
	CmdInviteReply Command = 12

	// CmdReset returns the device to a fresh install: no network, new keys,
	// no operator. A member is reset only with [Request.Force].
	CmdReset Command = 13

	// CmdWaiting hands the daemon changes waiting for votes, if the request
	// carries any, and answers with every one it holds.
	CmdWaiting Command = 14

	// CmdExit chooses this device's exit node, [Request.ExitNode], or none,
	// [Request.ExitOff], or says whether it serves as one, [Request.Serve].
	CmdExit Command = 15

	// CmdSubnet says whether this device routes its peers' subnets,
	// [Request.AcceptSubnets], or routes its own for them,
	// [Request.ServeSubnets].
	CmdSubnet Command = 16

	// CmdNames says whether this device resolves the public names the
	// network points at members to them, [Request.AcceptNames].
	CmdNames Command = 17

	// CmdPublish says whether this device serves the names the network
	// publishes on it, [Request.ServePublished].
	CmdPublish Command = 18

	// CmdPublished asks what an ingress serves: the one call the ingress
	// may make, answered in [Response.Published].
	CmdPublished Command = 19

	// CmdServing asks what this device ends TLS for: the one call the
	// terminator may make, answered in [Response.Serving].
	CmdServing Command = 20

	// CmdShare publishes this device under its own name, [Request.Share],
	// for as long as the call lasts: an [EventSharing] says the name, and
	// the response comes at the share's end.
	CmdShare Command = 21

	// CmdUnshare ends the share [Request.Share] names by its Path, whichever
	// call holds it, and every share where it names none.
	CmdUnshare Command = 22

	// CmdStatusPage asks what a status page served here shows, answered in
	// [Response.StatusPage]; the terminator's second call.
	CmdStatusPage Command = 23

	// CmdPing sends a TSMP ping through the tunnel to the member
	// [Request.Ping] names, answered in [Response.Ping].
	CmdPing Command = 24

	// CmdSettings changes this device's settings: [Request.HTTPSOnly],
	// [Request.Proxy], [Request.RelayName], [Request.DNS], [Request.Multicast]
	// and [Request.Groups], whichever it carries.
	CmdSettings Command = 25

	// CmdNewKeys asks, at [types.SchemaNewKeys], for the members' new keys
	// their announcements endorse, answered in [Response.NewKeys].
	CmdNewKeys Command = 26

	// CmdDevices asks what juistd knows of each member beyond the status,
	// this device included, answered in [Response.Devices].
	CmdDevices Command = 27
)

func (c Command) String() string {
	if c == cmdInvalid {
		return "no command"
	}
	if s, ok := requestShapes[c]; ok {
		return s.name
	}
	return fmt.Sprintf("command?<%d>", uint8(c))
}

// Known reports whether c is a command this build defines.
func (c Command) Known() bool {
	_, ok := requestShapes[c]
	return ok
}

// A Request is one IPC call.
type Request struct {
	Command Command `cbor:"1,keyasint"`

	// Records are encoded AUMs, for [CmdInform] and [CmdCreate]. They travel
	// as raw bytes so that they can only enter through types.DecodeAUM.
	Records [][]byte `cbor:"2,keyasint,omitempty"`

	// Invite and Name are the code or link to redeem and the member name to
	// ask for, for [CmdJoin].
	Invite string `cbor:"3,keyasint,omitempty"`
	Name   string `cbor:"4,keyasint,omitempty"`

	// SetOperator asks for the operator to become OperatorUID, for
	// [CmdSetOperator], [CmdCreate] and [CmdJoin]; 0 clears it. Only root or
	// the daemon's own user may.
	SetOperator bool   `cbor:"5,keyasint,omitempty"`
	OperatorUID uint32 `cbor:"6,keyasint,omitempty"`

	// Identity asks [CmdRotate] for a new identity key rather than new
	// WireGuard and encryption keys.
	Identity bool `cbor:"7,keyasint,omitempty"`

	// Offer configures a [CmdInvite], and Reply is a [CmdInviteReply].
	Offer *InviteOffer `cbor:"8,keyasint,omitempty"`
	Reply *InviteReply `cbor:"9,keyasint,omitempty"`

	// Orphans asks [CmdLog] for the stored records off the active chain as
	// well: what a caller needs to redo fork choice itself.
	Orphans bool `cbor:"10,keyasint,omitempty"`

	// 11 was Probe, retired; it is never reused.

	// Force lets [CmdReset] reset a device the log still lists.
	Force bool `cbor:"12,keyasint,omitempty"`

	// Elsewhere are the networks the host is in through its other juistd
	// instances, which [CmdJoin] refuses to join a second time.
	Elsewhere []types.Hash `cbor:"13,keyasint,omitempty"`

	// Waiting are encoded changes waiting for votes, for [CmdWaiting].
	Waiting [][]byte `cbor:"14,keyasint,omitempty"`

	// ExitNode, ExitOff and Serve are what a [CmdExit] sets, one of them;
	// ExitIsolate, with ExitNode, sends answers to connections that came in
	// by another device through it too.
	ExitNode    types.Identity `cbor:"15,keyasint,omitempty"`
	ExitOff     bool           `cbor:"16,keyasint,omitempty"`
	Serve       *bool          `cbor:"17,keyasint,omitempty"`
	ExitIsolate bool           `cbor:"20,keyasint,omitempty"`

	// ServeSubnets and AcceptSubnets are what a [CmdSubnet] sets, one of
	// them.
	ServeSubnets  *bool `cbor:"18,keyasint,omitempty"`
	AcceptSubnets *bool `cbor:"19,keyasint,omitempty"`

	// AcceptNames is what a [CmdNames] sets.
	AcceptNames *bool `cbor:"21,keyasint,omitempty"`

	// ServePublished is what a [CmdPublish] sets, if anything; ServeTo, with
	// it on, adds names whose TLS juist ends and where it sends them on, and
	// Unserve takes such names away, by label.
	ServePublished *bool     `cbor:"22,keyasint,omitempty"`
	ServeTo        []ServeTo `cbor:"23,keyasint,omitempty"`
	Unserve        []string  `cbor:"25,keyasint,omitempty"`

	// Account is the terminator's, which a [CmdServing] may carry, with
	// Listening, where it listens, and Unbound, where another program
	// holds the port, as ADDR:PORT; NoCert, the names it has no
	// certificate for; Stopping, that it stops. A [CmdPublished] carries
	// Listening and Unbound as the ingress's public ports.
	Account   *ACMEAccount `cbor:"24,keyasint,omitempty"`
	Listening []string     `cbor:"27,keyasint,omitempty"`
	Unbound   []string     `cbor:"28,keyasint,omitempty"`
	Stopping  bool         `cbor:"29,keyasint,omitempty"`
	NoCert    []NoCert     `cbor:"30,keyasint,omitempty"`

	// Share is what a [CmdShare] publishes, or a [CmdUnshare] ends.
	Share *ShareRequest `cbor:"26,keyasint,omitempty"`

	// Ping is the member a [CmdPing] pings.
	Ping types.Identity `cbor:"31,keyasint,omitempty"`

	// HTTPSOnly, Proxy and RelayName are what a [CmdSettings] sets: whether
	// this device sends nothing but TLS to relays on 443, the HTTP proxy it
	// reaches them through, "" for its environment's, and the public name
	// its relay serves on 443, "" for none.
	HTTPSOnly *bool   `cbor:"32,keyasint,omitempty"`
	Proxy     *string `cbor:"33,keyasint,omitempty"`
	RelayName *string `cbor:"34,keyasint,omitempty"`
	// DNS, which a [CmdSettings] sets too, is whether juistd takes the
	// host's DNS: for the network's names, and through an exit node.
	DNS *bool `cbor:"35,keyasint,omitempty"`
	// Multicast controls discovery; Groups is ["auto"], an IPv4 group list,
	// or empty to disable copies.
	Multicast *bool     `cbor:"36,keyasint,omitempty"`
	Groups    *[]string `cbor:"37,keyasint,omitempty"`
	// PortMapping, which a [CmdSettings] sets too, is whether this device
	// asks its router to map a port for it by UPnP, NAT-PMP or PCP.
	PortMapping *bool `cbor:"38,keyasint,omitempty"`
}

// MaxGroups bounds an explicit group list.
const MaxGroups = 16

// ParseGroup reads an IPv4 multicast group.
func ParseGroup(s string) (netip.Addr, error) {
	g, err := netip.ParseAddr(s)
	if err != nil || !g.Is4() || !g.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%q is no IPv4 multicast group", s)
	}
	return g, nil
}

func validGroups(gs *[]string) bool {
	if gs != nil && len(*gs) == 1 && (*gs)[0] == "auto" {
		return true
	}
	if gs == nil {
		return true
	}
	if len(*gs) > MaxGroups {
		return false
	}
	for _, g := range *gs {
		if _, err := ParseGroup(g); err != nil {
			return false
		}
	}
	return true
}

// Settings reports whether r sets any of the device's settings.
func (r *Request) Settings() bool {
	return r.HTTPSOnly != nil || r.Proxy != nil || r.RelayName != nil || r.DNS != nil || r.Multicast != nil || r.Groups != nil ||
		r.PortMapping != nil
}

// maxTerminatorAddrs caps the addresses a terminator reports, each way.
const maxTerminatorAddrs = 64

func validAddrPorts(aps []string) bool {
	if len(aps) > maxTerminatorAddrs {
		return false
	}
	for _, s := range aps {
		if _, err := netip.ParseAddrPort(s); err != nil {
			return false
		}
	}
	return true
}

// validPorts reports whether ps are ports an ingress may report, each a
// number from 1 to 65535, or 443/udp.
func validPorts(ps []string) bool {
	if len(ps) > MaxIngressPorts {
		return false
	}
	for _, s := range ps {
		if s == quicUnbound {
			continue
		}
		if n, err := strconv.ParseUint(s, 10, 16); err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
			return false
		}
	}
	return true
}

// MaxIngressPorts bounds the ports an ingress reports of each kind.
const MaxIngressPorts = 256

// A TerminatorReport is what a terminator tells juistd with each
// [CmdServing]: its account once known, where it listens, where another
// program holds the port, and the names it has no certificate for; or, last,
// that it stops.
type TerminatorReport struct {
	Account            *ACMEAccount
	Listening, Unbound []string
	NoCert             []NoCert
	Stopping           bool
}

// A NoCert is a name served that a client asked for and got no certificate,
// and why, at most [MaxNoCertWhy] bytes.
type NoCert struct {
	Name string `cbor:"1,keyasint"`
	Why  string `cbor:"2,keyasint,omitempty"`
}

// MaxNoCertWhy caps why a [NoCert] has no certificate.
const MaxNoCertWhy = 256

func validNoCerts(ns []NoCert) bool {
	if len(ns) > maxTerminatorAddrs {
		return false
	}
	for i, n := range ns {
		if n.Name == "" || len(n.Name) > 253 || len(n.Why) > MaxNoCertWhy || i > 0 && ns[i-1].Name >= n.Name {
			return false
		}
	}
	return true
}

// A ShareRequest is where the connections for this device's own name go, a
// loopback HOST:PORT, and its end in Unix seconds, zero for the call's; for a
// file or directory, also its path and the URL path it is reached under.
type ShareRequest struct {
	To    string `cbor:"1,keyasint"`
	Until int64  `cbor:"2,keyasint,omitempty"`
	What  string `cbor:"3,keyasint,omitempty"`
	Path  string `cbor:"4,keyasint,omitempty"`
}

// maxSharePath bounds a [ShareRequest]'s What and Path.
const maxSharePath = 4096

// Valid reports whether s goes to a port on loopback, ends after the epoch,
// and has a path, if any, under a segment of its own.
func (s *ShareRequest) Valid() bool {
	ap, err := netip.ParseAddrPort(s.To)
	return err == nil && ap.Addr().IsLoopback() && ap.Port() != 0 && s.Until >= 0 &&
		len(s.What) <= maxSharePath && len(s.Path) <= maxSharePath && (s.Path == "" || SharePrefix(s.Path) != "")
}

// SharePrefix is the first segment of a share's path, as "/SEGMENT/", which
// the terminator sends the share's requests by; empty where it has none.
func SharePrefix(path string) string {
	rest, ok := strings.CutPrefix(path, "/")
	seg, _, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 || seg == "" {
		return ""
	}
	return "/" + seg + "/"
}

// An ACMEAccount is the account a terminator takes its certificates under,
// as a CAA record names it: its URI, and the names the CA gives itself there.
type ACMEAccount struct {
	URI     string   `cbor:"1,keyasint"`
	Issuers []string `cbor:"2,keyasint,omitempty"`
}

// maxIssuers caps the CA's names an [ACMEAccount] carries.
const maxIssuers = 8

// Valid reports whether a fits in a CAA record as it is: an https URI and
// host names, none holding what would end the record's value.
func (a *ACMEAccount) Valid() bool {
	u, err := url.Parse(a.URI)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(a.URI) > 512 || len(a.Issuers) > maxIssuers {
		return false
	}
	for _, c := range a.URI {
		if c <= ' ' || c > '~' || c == '"' || c == ';' || c == '\\' {
			return false
		}
	}
	for _, i := range a.Issuers {
		if len(i) == 0 || len(i) > 253 || strings.Trim(i, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" {
			return false
		}
	}
	return true
}

// CAA is the records that bind name's certificates to a, one for each name
// the CA goes by; none for a nil a.
func (a *ACMEAccount) CAA(name string) []string {
	if a == nil {
		return nil
	}
	var out []string
	for _, issuer := range a.Issuers {
		out = append(out, fmt.Sprintf(`%s. CAA 0 issue "%s; accounturi=%s"`, name, issuer, a.URI))
	}
	return out
}

// MaxServeTo caps the names one [CmdPublish] says where to send on, and
// those a device keeps.
const MaxServeTo = types.MaxPublishedPerNode

// A ServeTo is a published name's label and the local address its plain
// connections go to, as HOST:PORT or [HTTP2To] of one, or a status page, as
// [StatusPageTo] has it.
type ServeTo struct {
	Label string `cbor:"1,keyasint"`
	To    string `cbor:"2,keyasint"`
	// Members says the service is for members alone: never served under a
	// name the log has public.
	Members bool `cbor:"3,keyasint,omitempty"`
}

// Valid reports whether s names one label or name of its own, and one
// HOST:PORT or status page.
func (s ServeTo) Valid() bool {
	if _, ok := StatusPageOf(s.To); ok {
		return s.Label == "" || types.ValidatePublishedLabel(s.Label) == nil
	}
	addr, _ := HTTP2Of(s.To)
	host, port, err := net.SplitHostPort(addr)
	n, perr := strconv.ParseUint(port, 10, 16)
	return (s.Label == "" || types.ValidatePublishedLabel(s.Label) == nil) && err == nil && perr == nil && n > 0 && host != "" &&
		!strings.ContainsAny(addr, " \t\n")
}

const (
	http2To = "h2c://"
	http3To = "h3+"
)

// HTTP2To is addr as the target of a service that takes HTTP/2 without TLS
// (h2c) besides HTTP/1.1, which the terminator then offers clients.
func HTTP2To(addr string) string { return http2To + addr }

// HTTP2Of is the address to names, and whether its service takes h2c.
func HTTP2Of(to string) (addr string, h2c bool) {
	to, _ = HTTP3Of(to)
	if addr, ok := strings.CutPrefix(to, http2To); ok {
		return addr, true
	}
	return to, false
}

// HTTP3To is to, an address or [HTTP2To] of one, as the target of a service
// that speaks HTTP, which the terminator then proxies, offering clients
// HTTP/3 besides.
func HTTP3To(to string) string { return http3To + to }

// HTTP3Of is what to names without HTTP/3, and whether clients are offered
// it.
func HTTP3Of(to string) (rest string, h3 bool) {
	if rest, ok := strings.CutPrefix(to, http3To); ok {
		return rest, true
	}
	return to, false
}

// OffersHTTP3 reports whether a name sent to to is offered HTTP/3, the
// terminator ending QUIC for it: its service speaks HTTP, or it is the
// status page.
func OffersHTTP3(to string) bool {
	_, h3 := HTTP3Of(to)
	_, page := StatusPageOf(to)
	return h3 || page
}

// MaxWaiting caps the changes one [CmdWaiting] request hands on.
const MaxWaiting = 16

// An InviteOffer is how an invite is offered.
type InviteOffer struct {
	// Port is the TCP port to listen on; host.DefaultPort gives way when
	// taken, any other is held to.
	Port uint16 `cbor:"1,keyasint,omitempty"`

	// LAN answers for the code on the local network, and DHT meets a guest
	// through the public DHT where the daemon is configured to.
	LAN bool `cbor:"2,keyasint,omitempty"`
	DHT bool `cbor:"3,keyasint,omitempty"`

	// Expires is how long the invite stays open, in seconds.
	Expires uint32 `cbor:"4,keyasint"`
}

// maxInviteExpiry bounds how long an invite may stay open.
const maxInviteExpiry = 7 * 24 * 3600

// An InviteReply is the caller's answer to an admission event: keep the
// guest waiting, admit it with the admin's statement, or refuse it.
type InviteReply struct {
	Waiting   *enroll.Waiting   `cbor:"1,keyasint,omitempty"`
	Name      string            `cbor:"2,keyasint,omitempty"`
	Admission *enroll.Admission `cbor:"3,keyasint,omitempty"`
	Refused   string            `cbor:"4,keyasint,omitempty"`

	// Salt is handed to the guest for the words the admin compares.
	Salt *enroll.Salt `cbor:"5,keyasint,omitempty"`
}

// A Response is one IPC reply. Err is set when the call failed, in which case
// nothing else is meaningful. A response carrying Event is not the last: the
// call is still running.
type Response struct {
	Err    string  `cbor:"1,keyasint,omitempty"`
	Status *Status `cbor:"2,keyasint,omitempty"`
	// 3 was Bootstrap, retired; it is never reused.
	Records [][]byte `cbor:"4,keyasint,omitempty"`
	Self    *Self    `cbor:"5,keyasint,omitempty"`
	Event   *Event   `cbor:"6,keyasint,omitempty"`

	// Orphans are encoded records off the active chain, for [Request.Orphans].
	Orphans [][]byte `cbor:"7,keyasint,omitempty"`

	// Proof answers [CmdRotate]: the rotated device's current identity key
	// signs [RotationProof] of the record. It is what shows the CLI that the
	// daemon holds the key of the device it claims to be.
	Proof *types.Sig `cbor:"8,keyasint,omitempty"`

	// Admission answers [CmdJoin] by a link that names its admin: that
	// admin's admission of this device, which the CLI checks against the
	// link itself rather than take the daemon's word for the network.
	Admission *enroll.Admission `cbor:"9,keyasint,omitempty"`

	// Waiting answers [CmdWaiting]: the encoded changes waiting for votes
	// the daemon holds.
	Waiting [][]byte `cbor:"10,keyasint,omitempty"`

	// Published answers [CmdPublished]. An ingress reads it with
	// [CallPublished], which ignores what it does not know.
	Published *Published `cbor:"11,keyasint,omitempty"`

	// Serving answers [CmdServing], read with [CallServing] likewise.
	Serving *Published `cbor:"12,keyasint,omitempty"`

	// StatusPage answers [CmdStatusPage], read with [CallStatusPage]
	// likewise.
	StatusPage *StatusPage `cbor:"13,keyasint,omitempty"`

	// Ping answers [CmdPing].
	Ping *Ping `cbor:"14,keyasint,omitempty"`

	// NewKeys answers [CmdNewKeys], one entry for each member whose keys
	// are known, endorsed by the signing key the log names.
	NewKeys []types.MemberKeys `cbor:"15,keyasint,omitempty"`

	// TakenIn answers [CmdLog] beside Records: when this device took each
	// in, in Unix seconds, 0 where it cannot tell.
	TakenIn []int64 `cbor:"16,keyasint,omitempty"`

	// Devices answers [CmdDevices].
	Devices []DeviceDetail `cbor:"17,keyasint,omitempty"`
}

// A DeviceDetail is what juistd knows of one member beyond the status.
type DeviceDetail struct {
	Identity types.Identity `cbor:"1,keyasint"`

	// Heard is when the member was last heard, in Unix seconds: its tunnel's
	// last handshake or its announcement, whichever is newer; zero if never.
	Heard int64 `cbor:"2,keyasint,omitempty"`

	// Version and Platform are what the member said it runs, as
	// "linux/amd64"; empty where it has not said. Asked is when it was last
	// asked, in Unix seconds.
	Version  string `cbor:"3,keyasint,omitempty"`
	Platform string `cbor:"4,keyasint,omitempty"`
	Asked    int64  `cbor:"5,keyasint,omitempty"`

	// Endpoint is the address the tunnel reaches the member at directly.
	Endpoint string `cbor:"6,keyasint,omitempty"`

	// Pair is the generation of the pair key the tunnel to the member is
	// given, zero for none; Ephemeral and KEMs say what made it. Group is
	// whether it is given the group key instead, and Installed whether
	// there is a tunnel to it whose key this device can name.
	Pair      uint64 `cbor:"7,keyasint,omitempty"`
	Ephemeral bool   `cbor:"8,keyasint,omitempty"`
	KEMs      bool   `cbor:"9,keyasint,omitempty"`
	Installed bool   `cbor:"10,keyasint,omitempty"`
	Group     bool   `cbor:"11,keyasint,omitempty"`
}

// A Ping is an echo's round trip in microseconds, or why none came back.
type Ping struct {
	Micros int64  `cbor:"1,keyasint,omitempty"`
	Err    string `cbor:"2,keyasint,omitempty"`
}

// RotationProof is what a rotated device's current identity key signs for
// [Response.Proof]. It is labelled, so the signature is not also one over
// the record itself.
func RotationProof(aum *types.AUM) []byte {
	h := aum.SigHash()
	return append([]byte(types.LabelRotationProof+"\x00"), h[:]...)
}

// Bootstrap is what a device joining through this one starts from. Everything
// in it is signed by its author, so handing it to a new member extends no trust.
type Bootstrap struct {
	// Endpoints are encoded member announcements, this node's own first.
	Endpoints [][]byte `cbor:"1,keyasint,omitempty"`

	// Leases are encoded freshness leases.
	Leases [][]byte `cbor:"2,keyasint,omitempty"`
}

// Self is the answer to [CmdSelf]: what an admin needs to put this device in
// a genesis record.
type Self struct {
	Identity types.Identity `cbor:"1,keyasint"`
	Keys     types.NodeKeys `cbor:"2,keyasint"`

	// Name is the member name this device proposes.
	Name string `cbor:"3,keyasint,omitempty"`

	// Signing and Signing87 are the device's signing keys, which a network
	// below [types.SchemaMLDSA87] and one at it name it by; Keys.Hybrid is
	// set.
	Signing   *types.SigningKey `cbor:"4,keyasint,omitempty"`
	Signing87 *types.SigningKey `cbor:"5,keyasint,omitempty"`
}

// An Event reports progress of a [CmdJoin] or a [CmdInvite].
type Event struct {
	Kind   uint8  `cbor:"1,keyasint"`
	Addr   string `cbor:"2,keyasint,omitempty"`
	Votes  uint32 `cbor:"3,keyasint,omitempty"`
	Quorum uint32 `cbor:"4,keyasint,omitempty"`

	// For a [CmdInvite]: the code and link offered and the port they listen
	// on, a guest's name and identity, a failure's text, and the join
	// request an admission event asks the caller to decide.
	Code     string              `cbor:"5,keyasint,omitempty"`
	Link     string              `cbor:"6,keyasint,omitempty"`
	Port     uint16              `cbor:"7,keyasint,omitempty"`
	Name     string              `cbor:"8,keyasint,omitempty"`
	Identity *types.Identity     `cbor:"9,keyasint,omitempty"`
	Text     string              `cbor:"10,keyasint,omitempty"`
	Join     *enroll.JoinRequest `cbor:"11,keyasint,omitempty"`

	// Reveal is the nonce the guest revealed for the salt the caller sent,
	// for [EventInviteReveal]. The caller holds it to Join's commitment.
	Reveal *enroll.Nonce `cbor:"12,keyasint,omitempty"`
}

// Kinds of a [CmdInvite] event. A join's events use guest.EventKind, below
// these.
const (
	EventInviteReady   uint8 = 16 // Code, Link and Port are offered
	EventInviteFailed  uint8 = 18 // a connection ended; the invite is open
	EventInviteJoined  uint8 = 19 // the guest stored the log
	EventInviteNoLAN   uint8 = 20 // the code cannot be found on the LAN
	EventInviteNoDHT   uint8 = 21 // the link cannot meet through the DHT
	EventInviteAdmit   uint8 = 22 // decide Join, and answer with replies
	EventCodeVoided    uint8 = 23 // a wrong code spent the code; the link works
	EventInviteNoRelay uint8 = 24 // the invite cannot wait at the relay at Addr; it keeps trying
	EventInviteReveal  uint8 = 25 // the guest's nonce, for the salt the caller sent

	EventSharing uint8 = 26 // a [CmdShare] publishes Name
)

// A reqField is one of a [Request]'s optional fields.
type reqField uint32

const (
	fRecords     reqField = 1 << iota
	fInvite               // Invite
	fName                 // Name
	fSetOperator          // SetOperator and OperatorUID
	fIdentity
	fOffer
	fReply
	fOrphans
	fForce
	fWaiting
	fExit
	fSubnet
	fNames
	fPublish
	fAccount // Account, NoCert and Stopping
	fShare
	fPing
	fListening // Listening and Unbound
	fSettings  // HTTPSOnly, Proxy, RelayName, DNS, Multicast, Groups and PortMapping
)

// present lists the optional fields r sets.
func (r *Request) present() reqField {
	var f reqField
	for _, p := range []struct {
		set bool
		f   reqField
	}{
		{len(r.Records) > 0, fRecords}, {r.Invite != "", fInvite}, {r.Name != "", fName},
		{r.SetOperator || r.OperatorUID != 0, fSetOperator}, {r.Identity, fIdentity},
		{r.Offer != nil, fOffer}, {r.Reply != nil, fReply}, {r.Orphans, fOrphans},
		{r.Force, fForce}, {len(r.Waiting) > 0, fWaiting},
		{!r.ExitNode.IsZero() || r.ExitOff || r.Serve != nil || r.ExitIsolate, fExit},
		{r.ServeSubnets != nil || r.AcceptSubnets != nil, fSubnet},
		{r.AcceptNames != nil, fNames},
		{r.ServePublished != nil || len(r.ServeTo) > 0 || len(r.Unserve) > 0, fPublish},
		{r.Account != nil || len(r.NoCert) > 0 || r.Stopping, fAccount},
		{len(r.Listening) > 0 || len(r.Unbound) > 0, fListening},
		{r.Share != nil, fShare}, {!r.Ping.IsZero(), fPing},
		{r.Settings(), fSettings},
	} {
		if p.set {
			f |= p.f
		}
	}
	return f
}

// A requestShape is a command's name, what its request may carry, and how it
// is refused.
type requestShape struct {
	name  string
	takes reqField
	check func(*Request) bool // what the command needs, nil for nothing
	shape string              // the refusal's text, empty for the generic one
}

var requestShapes = map[Command]requestShape{
	CmdStatus:  {name: "status"},
	CmdLog:     {name: "log", takes: fOrphans},
	CmdSelf:    {name: "self"},
	CmdNewKeys: {name: "new-keys"},
	CmdDevices: {name: "devices"},
	CmdUnstage: {name: "unstage"},
	CmdRotate:  {name: "rotate", takes: fIdentity},
	CmdReset:   {name: "reset", takes: fForce},
	CmdExit: {name: "exit", takes: fExit, shape: "an exit request sets an exit node, isolated or not, off, or serving, and one of them",
		check: func(r *Request) bool {
			n := 0
			for _, set := range []bool{!r.ExitNode.IsZero(), r.ExitOff, r.Serve != nil} {
				if set {
					n++
				}
			}
			return n == 1 && (!r.ExitIsolate || !r.ExitNode.IsZero())
		}},
	CmdSubnet: {name: "subnet", takes: fSubnet, shape: "a subnet request sets serving or accepting, and one of them",
		check: func(r *Request) bool { return (r.ServeSubnets != nil) != (r.AcceptSubnets != nil) }},
	CmdNames: {name: "names", takes: fNames, shape: "a names request sets accepting, and nothing else",
		check: func(r *Request) bool { return r.AcceptNames != nil }},
	CmdPublish: {name: "publish", takes: fPublish, shape: fmt.Sprintf("a publish request sets serving, or adds or takes away where to "+
		"for at most %d names, not both", MaxServeTo),
		check: func(r *Request) bool {
			switch {
			case len(r.ServeTo) > MaxServeTo || len(r.Unserve) > MaxServeTo || len(r.ServeTo) > 0 && len(r.Unserve) > 0:
				return false
			case len(r.ServeTo) > 0:
				if r.ServePublished == nil || !*r.ServePublished {
					return false
				}
			case len(r.Unserve) > 0:
				if r.ServePublished != nil {
					return false
				}
			case r.ServePublished == nil:
				return false
			}
			for i, s := range r.ServeTo {
				if !s.Valid() || i > 0 && r.ServeTo[i-1].Label >= s.Label {
					return false
				}
			}
			for i, label := range r.Unserve {
				if label != "" && types.ValidateLabel(label) != nil || i > 0 && r.Unserve[i-1] >= label {
					return false
				}
			}
			return true
		}},
	CmdPublished: {name: "published", takes: fListening, shape: "a published request carries the ingress's ports and nothing else",
		check: func(r *Request) bool { return validPorts(r.Listening) && validPorts(r.Unbound) }},
	CmdUnshare: {name: "unshare", takes: fShare, shape: "an unshare request names a share by its path, or nothing",
		check: func(r *Request) bool {
			return r.Share == nil || r.Share.To == "" && r.Share.Until == 0 && r.Share.What == "" &&
				len(r.Share.Path) <= maxSharePath
		}},
	CmdStatusPage: {name: "status page"},
	CmdPing: {name: "ping", takes: fPing, shape: "a ping request names a member and nothing else",
		check: func(r *Request) bool { return !r.Ping.IsZero() }},
	CmdSettings: {name: "settings", takes: fSettings, shape: "a settings request sets HTTPS alone, a proxy, a relay's name, DNS or multicast, and nothing else",
		check: func(r *Request) bool {
			return r.Settings() && validGroups(r.Groups) &&
				(r.Proxy == nil || ValidProxy(*r.Proxy) == nil) &&
				(r.RelayName == nil || *r.RelayName == "" || types.ValidateHostName(*r.RelayName) == nil)
		}},
	CmdShare: {name: "share", takes: fShare, shape: "a share request carries where to, on loopback, and an end, and nothing else",
		check: func(r *Request) bool { return r.Share != nil && r.Share.Valid() }},
	CmdServing: {name: "serving", takes: fAccount | fListening, shape: "a serving request carries the terminator's account and where it listens, and nothing else",
		check: func(r *Request) bool {
			return (r.Account == nil || r.Account.Valid()) && validAddrPorts(r.Listening) && validAddrPorts(r.Unbound) &&
				validNoCerts(r.NoCert)
		}},
	CmdWaiting: {name: "waiting", takes: fWaiting, shape: fmt.Sprintf("a waiting request carries at most %d changes and nothing else", MaxWaiting),
		check: func(r *Request) bool { return len(r.Waiting) <= MaxWaiting }},
	CmdInform: {name: "inform", takes: fRecords, shape: "an inform request carries records and nothing else",
		check: func(r *Request) bool { return len(r.Records) > 0 }},
	CmdCreate: {name: "create", takes: fRecords | fSetOperator, shape: "a create request carries one genesis record",
		check: func(r *Request) bool { return len(r.Records) == 1 }},
	CmdJoin: {name: "join", takes: fInvite | fName | fSetOperator, shape: "a join request carries an invite",
		check: func(r *Request) bool { return r.Invite != "" && len(r.Invite) <= maxInvite }},
	CmdSetOperator: {name: "set-operator", takes: fSetOperator, shape: "a set-operator request carries an operator and nothing else",
		check: func(r *Request) bool { return r.SetOperator }},
	CmdInvite: {name: "invite", takes: fOffer, shape: "an invite request carries how the invite is offered and nothing else",
		check: func(r *Request) bool {
			return r.Offer != nil && r.Offer.Expires != 0 && r.Offer.Expires <= maxInviteExpiry
		}},
	CmdInviteReply: {name: "invite-reply", takes: fReply, shape: "an invite reply carries the reply and nothing else",
		check: func(r *Request) bool { return r.Reply != nil }},
}

func (r *Request) validate() error {
	s, ok := requestShapes[r.Command]
	if !ok {
		return fmt.Errorf("ipc: request has %v", r.Command)
	}
	if r.present()&^s.takes != 0 || s.check != nil && !s.check(r) {
		if s.shape == "" {
			return fmt.Errorf("ipc: a %v request carries fields it does not take", r.Command)
		}
		return errors.New("ipc: " + s.shape)
	}
	if !r.SetOperator && r.OperatorUID != 0 {
		return errors.New("ipc: an operator is only named when setting one")
	}
	if len(r.Records) > MaxRecords {
		return fmt.Errorf("ipc: request carries %d records, over the %d limit", len(r.Records), MaxRecords)
	}
	switch {
	case r.Name != "":
		if err := types.ValidateName(r.Name); err != nil {
			return fmt.Errorf("ipc: member name: %w", err)
		}
	case r.Reply != nil:
		return r.Reply.validate()
	}
	return nil
}

// validate holds a reply to exactly one answer, well formed.
func (p *InviteReply) validate() error {
	answers := 0
	if p.Waiting != nil {
		answers++
	}
	if p.Salt != nil {
		answers++
	}
	if p.Admission != nil {
		answers++
		if err := types.ValidateName(p.Name); err != nil || p.Name == "" {
			return errors.New("ipc: an admission reply names the member it admitted")
		}
	}
	if p.Refused != "" {
		answers++
		if err := types.ValidateText("reason", p.Refused, enroll.MaxReasonLen); err != nil {
			return fmt.Errorf("ipc: %w", err)
		}
	}
	if answers != 1 {
		return errors.New("ipc: an invite reply carries exactly one answer")
	}
	return nil
}

// The IPC codec is the same canonical CBOR discipline as the rest of the
// project, with its own limits. It is fuzzed: this is the one parser every
// local user can reach.
var encMode = func() cbor.EncMode {
	m, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Sprintf("ipc: building the IPC encoder: %v", err))
	}
	return m
}()

func decMode(maxArray int) cbor.DecMode {
	m, err := types.StrictDecOptions(maxNestedLevels, maxArray, maxMapPairs).DecMode()
	if err != nil {
		panic(fmt.Sprintf("ipc: building the IPC decoder: %v", err))
	}
	return m
}

var (
	requestDec  = decMode(types.MaxNodesBelow87)
	responseDec = decMode(1 << 16)
)

func encode(v any, limit int) ([]byte, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("ipc: encoding an IPC message: %w", err)
	}
	if len(b) > limit {
		return nil, fmt.Errorf("ipc: IPC message is %d bytes, over the %d limit", len(b), limit)
	}
	return b, nil
}

// DecodeRequest decodes and shape-checks an IPC request. Exported for the
// fuzz target.
func DecodeRequest(b []byte) (Request, error) {
	r, err := types.DecodeCanonical[Request](requestDec, b, MaxRequest)
	if err != nil {
		return Request{}, err
	}
	if err := r.validate(); err != nil {
		return Request{}, err
	}
	return r, nil
}

// DecodeResponse decodes an IPC reply.
func DecodeResponse(b []byte) (Response, error) {
	return types.DecodeCanonical[Response](responseDec, b, MaxResponse)
}

// makePrintable makes every string v points to, however deeply nested, safe
// to print. The daemon is the less trusted side of the socket, and what it
// says reaches the operator's terminal, hints to paste included.
func makePrintable(v any) { printableValue(reflect.ValueOf(v)) }

// MakePrintable makes every string v points to safe to print, as a call
// does with what the daemon answers.
func MakePrintable(v any) { makePrintable(v) }

var (
	addrType     = reflect.TypeFor[netip.Addr]()
	addrPortType = reflect.TypeFor[netip.AddrPort]()
)

func printableValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if s := v.String(); v.CanSet() && printable(s) != s {
			v.SetString(printable(s))
		}
	case reflect.Pointer:
		if !v.IsNil() {
			printableValue(v.Elem())
		}
	case reflect.Interface:
		if !v.IsNil() && v.CanSet() {
			c := reflect.New(v.Elem().Type()).Elem()
			c.Set(v.Elem())
			printableValue(c)
			v.Set(c)
		}
	case reflect.Struct:
		switch t := v.Type(); {
		case !v.CanSet():
		case t == addrType:
			// A zone is the one string an address carries.
			if a := v.Interface().(netip.Addr); printable(a.Zone()) != a.Zone() {
				v.Set(reflect.ValueOf(a.WithZone("")))
			}
		case t == addrPortType:
			if ap := v.Interface().(netip.AddrPort); printable(ap.Addr().Zone()) != ap.Addr().Zone() {
				v.Set(reflect.ValueOf(netip.AddrPortFrom(ap.Addr().WithZone(""), ap.Port())))
			}
		default:
			for i := range t.NumField() {
				if t.Field(i).IsExported() {
					printableValue(v.Field(i))
				}
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		for i := range v.Len() {
			printableValue(v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			nk := reflect.New(k.Type()).Elem()
			nk.Set(k)
			printableValue(nk)
			nv := reflect.New(v.Type().Elem()).Elem()
			nv.Set(v.MapIndex(k))
			printableValue(nv)
			v.SetMapIndex(k, reflect.Value{})
			v.SetMapIndex(nk, nv)
		}
	}
}

// Printable is s as [MakePrintable] leaves it, for a name from a record.
func Printable(s string) string { return printable(s) }

// printable turns line breaks into spaces, so that nothing the daemon says
// starts a line of its own, such as one that reads as the CLI's hint, and
// replaces other control, format and bidirectional-override characters.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\r', r == '\v', r == '\f', r == '\u0085', unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), unicode.In(r, unicode.Cf),
			r == utf8.RuneError:
			return '\uFFFD'
		}
		return r
	}, s)
}

// Timeouts on a call.
const (
	// CallTimeout bounds each step of a call that reports no progress.
	CallTimeout = 30 * time.Second

	// eventTimeout is how long a streaming client waits for the next frame
	// of a call that is still running.
	eventTimeout = 3 * time.Minute
)

// MaxReply caps one reply inside a conversation.
const MaxReply = 64 << 10

// Messages on the socket are length-prefixed, checked against the limit before
// anything is buffered.
func ReadMessage(c net.Conn, limit uint32) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, fmt.Errorf("ipc: reading an IPC header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > limit {
		return nil, fmt.Errorf("ipc: peer announced a %d-byte IPC message, over the %d limit", n, limit)
	}
	// Grown as the bytes arrive, not allocated from the announced size, so a
	// caller that announces the maximum and sends nothing costs nothing.
	var buf bytes.Buffer
	buf.Grow(min(int(n), 32<<10))
	if _, err := io.CopyN(&buf, c, int64(n)); err != nil {
		return nil, fmt.Errorf("ipc: reading an IPC body: %w", err)
	}
	return buf.Bytes(), nil
}

func WriteMessage(c net.Conn, v any, limit int) error {
	b, err := encode(v, limit)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := c.Write(append(hdr[:], b...)); err != nil {
		return fmt.Errorf("ipc: writing an IPC message: %w", err)
	}
	return nil
}

// --- client side -----------------------------------------------------------

// A Dialer opens a connection to a daemon: its socket, or a pipe into a
// daemon in the same process.
type Dialer func() (net.Conn, error)

// Socket dials the control socket at path.
func Socket(path string) Dialer {
	return func() (net.Conn, error) { return net.DialTimeout("unix", path, 5*time.Second) }
}

// Call sends one request to a daemon's IPC socket and returns its reply. The
// CLI's half of the protocol, kept here so both halves stay in one file.
func Call(path string, req Request) (Response, error) {
	return CallVia(Socket(path), req)
}

// CallVia is [Call] over the connection dial opens.
func CallVia(dial Dialer, req Request) (Response, error) {
	return StreamVia(context.Background(), dial, req, nil)
}

// Stream is [Call] for a request that reports progress: onEvent receives each
// event until the reply arrives. A nil onEvent refuses a streaming reply.
// Ending ctx hangs up, which ends the call on the daemon's side too.
func Stream(ctx context.Context, path string, req Request, onEvent func(*Event)) (Response, error) {
	return StreamVia(ctx, Socket(path), req, onEvent)
}

// StreamVia is [Stream] over the connection dial opens.
func StreamVia(ctx context.Context, dial Dialer, req Request, onEvent func(*Event)) (Response, error) {
	if onEvent == nil {
		return converse(ctx, dial, req, nil, eventTimeout)
	}
	return converse(ctx, dial, req, func(_ context.Context, e *Event, _ func(Request) error) error {
		onEvent(e)
		return nil
	}, eventTimeout)
}

// Converse is [Stream] for a [CmdInvite]: onEvent may answer an event with
// replies, and an error from it hangs up. The context onEvent gets ends when
// the connection does, so a caller waiting on something else hears that the
// daemon gave up. An invite waits for its guest as long as it is open, so no
// silence ends the call; ctx does.
func Converse(ctx context.Context, path string, req Request,
	onEvent func(ctx context.Context, e *Event, reply func(Request) error) error) (Response, error) {
	return converse(ctx, Socket(path), req, onEvent, 0)
}

// ConverseVia is [Converse] over dial.
func ConverseVia(ctx context.Context, dial Dialer, req Request,
	onEvent func(ctx context.Context, e *Event, reply func(Request) error) error) (Response, error) {
	return converse(ctx, dial, req, onEvent, 0)
}

// converse runs a call, waiting at most idle between frames once the first
// has come; zero waits for as long as ctx lets it.
func converse(ctx context.Context, dial Dialer, req Request,
	onEvent func(context.Context, *Event, func(Request) error) error, idle time.Duration) (Response, error) {
	c, err := dial()
	if err != nil {
		return Response{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	first := CallTimeout
	if onEvent != nil {
		// Before its first report a call may be dialling and shaking hands.
		first = eventTimeout
	}
	_ = c.SetWriteDeadline(time.Now().Add(CallTimeout))
	if err := WriteMessage(c, &req, MaxRequest); err != nil {
		return Response{}, err
	}
	reply := func(r Request) error {
		r.Command = CmdInviteReply
		_ = c.SetWriteDeadline(time.Now().Add(CallTimeout))
		return WriteMessage(c, &r, MaxReply)
	}

	// Frames are read on their own goroutine, so that the connection ending
	// is noticed while onEvent is still busy.
	type frame struct {
		raw []byte
		err error
	}
	// The reader closes frames when it stops, so the loop below always
	// ends; quit tells it that nobody is left to take a frame.
	frames := make(chan frame, 8)
	quit := make(chan struct{})
	defer close(quit)
	connCtx, connDone := context.WithCancel(ctx)
	defer connDone()
	go func() {
		defer close(frames)
		wait := first
		for {
			var until time.Time
			if wait > 0 {
				until = time.Now().Add(wait)
			}
			_ = c.SetReadDeadline(until)
			raw, err := ReadMessage(c, MaxResponse)
			if err != nil {
				connDone()
			}
			select {
			case frames <- frame{raw, err}:
			case <-quit:
				return
			}
			if err != nil {
				return
			}
			wait = idle
		}
	}()
	for f := range frames {
		if f.err != nil {
			if ctx.Err() != nil {
				return Response{}, ctx.Err()
			}
			return Response{}, f.err
		}
		resp, err := DecodeResponse(f.raw)
		if err != nil {
			return Response{}, err
		}
		makePrintable(&resp)
		if resp.Event == nil {
			if resp.Err != "" {
				return resp, errors.New(resp.Err)
			}
			return resp, nil
		}
		if onEvent == nil {
			return Response{}, errors.New("ipc: an unexpected progress report")
		}
		if err := onEvent(connCtx, resp.Event, reply); err != nil {
			return Response{}, err
		}
	}
	return Response{}, errors.New("ipc: the connection ended")
}

// SocketName is the socket's name inside a juist state directory.
const SocketName = "daemon.sock"

// SocketPath returns the control socket's path for a state directory.
func SocketPath(home string) string { return filepath.Join(home, SocketName) }
