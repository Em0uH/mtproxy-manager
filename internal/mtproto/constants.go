package mtproto

// Protocol transport tags carried inside the 64-byte obfuscated2 header (bytes 56..60).
const (
	ProtoTagAbridged           uint32 = 0xefefefef
	ProtoTagIntermediate       uint32 = 0xeeeeeeee
	ProtoTagPaddedIntermediate uint32 = 0xdddddddd
)

// Telegram internal Middle-Proxy RPC opcodes (little-endian uint32).
const (
	RPCNonce          uint32 = 0x7acb87aa
	RPCHandshake      uint32 = 0x7682eef5
	RPCHandshakeError uint32 = 0x6a27beda
	RPCProxyReq       uint32 = 0x36cef1ee
	RPCProxyAns       uint32 = 0x4403da0d
	RPCCloseConn      uint32 = 0x1fcf425d
	RPCCloseExt       uint32 = 0x5eb634a2
	RPCSimpleAck      uint32 = 0x3bac409b
	RPCPing           uint32 = 0x5730a2df
	RPCPong           uint32 = 0x8430eaa7

	RPCCryptoAES uint32 = 1
	TLProxyTag   uint32 = 0xdb1e26ae

	// RPC_PROXY_REQ flags matching TelegramMessenger/MTProxy and mtprotoproxy
	FlagNotEncrypted uint32 = 0x00000002
	FlagHasExtra     uint32 = 0x00000008
	FlagMTFront      uint32 = 0x00001000
	FlagExtMode2     uint32 = 0x00020000
	FlagPad          uint32 = 0x08000000
	FlagMedium       uint32 = 0x20000000
	FlagCompact      uint32 = 0x40000000
)

// Official Telegram Datacenter IPv4 endpoints for Direct-to-DC mode.
var DirectDCIPv4 = map[int][]string{
	1: {"149.154.175.53:443", "149.154.175.50:443"},
	2: {"149.154.167.51:443", "149.154.167.50:443", "149.154.167.41:443"},
	3: {"149.154.175.100:443"},
	4: {"149.154.167.91:443", "149.154.167.92:443"},
	5: {"91.108.56.130:443", "91.108.56.100:443", "91.108.56.165:443"},
}

// Official Telegram Middle-Proxy IPv4 fallbacks if proxy-multi.conf has not been fetched yet.
var FallbackMiddleDCIPv4 = map[int][]string{
	1: {"149.154.175.50:8888", "149.154.175.50:443"},
	2: {"149.154.167.50:8888", "149.154.167.51:8888"},
	3: {"149.154.175.100:8888"},
	4: {"149.154.167.92:8888", "91.108.4.185:8888"},
	5: {"91.108.56.100:8888", "91.108.56.165:8888"},
}

// Media/CDN DC aliases mapped to nearest production DC when needed.
var dcFallbackMap = map[int]int{
	203: 2,
}

// AbsDC normalizes signed MTProto DC IDs (negative means media connection) to positive IDs.
func AbsDC(dc int) int {
	if dc < 0 {
		dc = -dc
	}
	if dc == 0 {
		return 2
	}
	return dc
}

// ResolveDirectAddrs returns candidate Telegram DC IPv4 addresses for the requested DC ID.
func ResolveDirectAddrs(dc int) []string {
	abs := AbsDC(dc)
	if addrs, ok := DirectDCIPv4[abs]; ok {
		return addrs
	}
	if mapped, ok := dcFallbackMap[abs]; ok {
		return DirectDCIPv4[mapped]
	}
	return DirectDCIPv4[2]
}
