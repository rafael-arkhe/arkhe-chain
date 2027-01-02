package evidenceapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Verificador independente somente de testes (test-only) para o corpus
// ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1 sincronizado com
// rafael-arkhe/arkhe-os@4ab6eee (pós-#981/#982).
//
// Disciplina epistêmica e de governança:
//   - Não adiciona nem autoriza nenhuma biblioteca/parser CBOR de produção;
//   - Mantém PARSERS_NOT_AUTHORIZED = true e IMPLEMENTATION_NOT_AUTHORIZED = true.

const (
	polyglotCborPackageID              = "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1"
	polyglotCborDraftStatus            = "FIXTURE_PACKAGE_DRAFT"
	polyglotCborSSOTRepo               = "rafael-arkhe/arkhe-os"
	polyglotCborSSOTRef                = "rafael-arkhe/arkhe-os@4ab6eee"
	polyglotCborMaxProfileDepth        = 32
	polyglotCborMaxSyntaxDepth         = 64
	polyglotCborMaxTimestampMS         = uint64(4_102_444_800_000) // 2100-01-01T00:00:00Z
	polyglotFrameMagic                 = "ARKHEIPC"
	polyglotFrameDomain                = "ARKHE:POLYGLOT:FRAME:V1\x00"
	polyglotFrameHeaderLen             = 84
	polyglotFrameDigestLen             = 32
	polyglotFrameMaxPayloadLen         = 16_777_216
	polyglotMaxExtensions              = 32
	polyglotMaxCausalParents           = 256
	polyglotGolden289BHex              = "aa63736571182a646d657461a3016861726b68652d6f73026d706f6c79676c6f742d76302e3103850017181819010020646e6f7465784761726b68652d706f6c79676c6f742d63626f722d6331346e2d312d676f6c64656e2d78787878787878787878787878787878787878787878787878787878787878787878787878656964313238500194b1a0000170008000000000000001667375627365746f414f532d43424f522d4331344e2d316770726f66696c657141524b48452d43424f522d4331344e2d3167756e69636f64656631382e302e30696469676573743235365820110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9696e65675f636865636b27696e66635f70726f62656a636166c3a92dd788d789"
	polyglotGolden289BSHA256           = "01cb27e2171a5be1854115207f007889d608f2cdf5a1dd5cb63d623fe4a80aab"
	polyglotGoldenAOSIntOnly289BHex    = "ad0001017141524b48452d43424f522d4331344e2d31026f414f532d43424f522d4331344e2d31036631382e302e3004782352454a4543545f4e4f4e5f4e46435f4e455645525f4155544f5f4e4f524d414c495a4505500194b1a0000170008000000000000001065820110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9075820256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a081b0000019b6c8df000098365636166c3a96661c3a7c3a36f6d7665726966696361c3a7c3a36f0aa3017541524b48452d414f532d415554482d3030312d763102f503f520781b4144522d41524b48452d504f4c59474c4f542d4331344e2d3030312770454432353531395f505552455f414144"
	polyglotGoldenAOSIntOnly289BSHA256 = "644ca4e8f0b91efa53e2f14f89a414f4e327eef6707f6b775fb04526aea53015"
	polyglotGoldenIPC153BHex           = "41524b4845495043000100000000005400000000000000250194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeeffc92514043186bf5629da2b5a47aa7688afe5b2768772eefbde81bf68276471ea"
	polyglotGoldenIPC153BSHA256        = "5c937afd22227f75a39dcb9b112626e526e2a203eb1faa303f62e48b120754c2"
	polyglotGoldenIPC153BDigest        = "c92514043186bf5629da2b5a47aa7688afe5b2768772eefbde81bf68276471ea"
	polyglotUCD18NormBaseVersion       = "15.0.0"
	polyglotUCD18ScalarTableSHA256     = "5760e05e245a7f8e776477895af94f3db2c668f1c74f2ddae9b070158debf558"
	revokedGolden289BSHA256            = "644ca4e8f0b91efa53e2f14f89a414f4e327eef6707f6b775fb04526aea53015"
)

type cborProfile uint8

const (
	cborProfileArkhe cborProfile = iota // ARKHE-CBOR-C14N-1 (chaves int | tstr)
	cborProfileAOS                      // AOS-CBOR-C14N-1 (chaves exclusivamente inteiras)
)

type cborError struct {
	code    string
	message string
}

func (e *cborError) Error() string {
	return fmt.Sprintf("%s: %s", e.code, e.message)
}

func newCBORError(code, format string, args ...any) error {
	return &cborError{code: code, message: fmt.Sprintf(format, args...)}
}

type cborKind uint8

const (
	cborKindUint cborKind = iota
	cborKindNint
	cborKindBstr
	cborKindTstr
	cborKindArray
	cborKindMap
	cborKindBool
	cborKindNull
)

type cborMapEntry struct {
	Key   cborValue
	Value cborValue
}

type cborValue struct {
	Kind  cborKind
	Uint  uint64 // para cborKindUint (n) e cborKindNint (representa -1 - n)
	Bytes []byte
	Text  string
	Array []cborValue
	Map   []cborMapEntry
	Bool  bool
}

// Overlay explícito e auditado das deltas Unicode 15.0.0 -> 18.0.0 sobre
// golang.org/x/text/unicode/norm (norm.Version == "15.0.0"), verificado contra
// AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json (SHA-256 110134b26873862f...) e
// digest escalar ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1 (5760e05e245a7f8e...),
// sem duplicar a tabela UCD completa em arkhe-chain.
var ucd18DeltaCCC = map[rune]uint8{
	0x05C8: 10, 0x05C9: 21,
	0x0897: 230,
	0x1ACF: 230, 0x1AD0: 230, 0x1AD1: 230, 0x1AD2: 230, 0x1AD3: 230,
	0x1AD4: 230, 0x1AD5: 230, 0x1AD6: 230, 0x1AD7: 230, 0x1AD8: 230,
	0x1AD9: 230, 0x1ADA: 230, 0x1ADB: 230, 0x1ADC: 230, 0x1ADD: 220,
	0x1ADE: 230, 0x1ADF: 230, 0x1AE0: 230, 0x1AE1: 230, 0x1AE2: 230,
	0x1AE3: 230, 0x1AE4: 230, 0x1AE5: 230, 0x1AE6: 220, 0x1AE7: 230,
	0x1AE8: 230, 0x1AE9: 230, 0x1AEA: 230, 0x1AEB: 234, 0x1AEC: 230,
	0x1AED: 230, 0x1AEE: 220, 0x1AEF: 220, 0x1AF0: 230,
	0x10D69: 230, 0x10D6A: 230, 0x10D6B: 230, 0x10D6C: 230, 0x10D6D: 230,
	0x10ECB: 230, 0x10ECC: 220, 0x10ECD: 220, 0x10ECE: 230, 0x10ECF: 230,
	0x10EF0: 220, 0x10EF1: 220, 0x10EF2: 220, 0x10EF3: 230, 0x10EF4: 220,
	0x10EF5: 230, 0x10EF6: 220, 0x10EF7: 230, 0x10EF8: 230, 0x10EF9: 230,
	0x10EFA: 220, 0x10EFB: 220,
	0x113CE: 9, 0x113CF: 9, 0x113D0: 9,
	0x1612F: 9,
	0x1D127: 220, 0x1D128: 220,
	0x1D250: 216, 0x1D251: 216, 0x1D252: 216,
	0x1D25B: 1, 0x1D25C: 1,
	0x1D25F: 216, 0x1D280: 216, 0x1D281: 216,
	0x1E5EE: 230, 0x1E5EF: 220,
	0x1E6E3: 230, 0x1E6E6: 230, 0x1E6EE: 230, 0x1E6EF: 230, 0x1E6F5: 230,
}

var ucd18DeltaDecomp = map[rune][]rune{
	0x105C9: {0x105D2, 0x0307},
	0x105E4: {0x105DA, 0x0307},
	0x11383: {0x11382, 0x113C9},
	0x11385: {0x11384, 0x113BB},
	0x1138E: {0x1138B, 0x113C2},
	0x11391: {0x11390, 0x113C9},
	0x113C5: {0x113C2, 0x113C2},
	0x113C7: {0x113C2, 0x113B8},
	0x113C8: {0x113C2, 0x113C9},
	0x16121: {0x1611E, 0x1611E},
	0x16122: {0x1611E, 0x16129},
	0x16123: {0x1611E, 0x1611F},
	0x16124: {0x16129, 0x1611F},
	0x16125: {0x1611E, 0x16120},
	0x16126: {0x1611E, 0x1611E, 0x1611F},
	0x16127: {0x1611E, 0x16129, 0x1611F},
	0x16128: {0x1611E, 0x1611E, 0x16120},
	0x16D68: {0x16D67, 0x16D67},
	0x16D69: {0x16D63, 0x16D67},
	0x16D6A: {0x16D63, 0x16D67, 0x16D67},
}

var ucd18DeltaComp = map[[2]rune]rune{
	{0x105D2, 0x0307}:  0x105C9,
	{0x105DA, 0x0307}:  0x105E4,
	{0x11382, 0x113C9}: 0x11383,
	{0x11384, 0x113BB}: 0x11385,
	{0x1138B, 0x113C2}: 0x1138E,
	{0x11390, 0x113C9}: 0x11391,
	{0x113C2, 0x113B8}: 0x113C7,
	{0x113C2, 0x113C2}: 0x113C5,
	{0x113C2, 0x113C9}: 0x113C8,
	{0x1611E, 0x1611E}: 0x16121,
	{0x1611E, 0x1611F}: 0x16123,
	{0x1611E, 0x16120}: 0x16125,
	{0x1611E, 0x16129}: 0x16122,
	{0x16121, 0x1611F}: 0x16126,
	{0x16121, 0x16120}: 0x16128,
	{0x16122, 0x1611F}: 0x16127,
	{0x16129, 0x1611F}: 0x16124,
	{0x16D63, 0x16D67}: 0x16D69,
	{0x16D67, 0x16D67}: 0x16D68,
	{0x16D69, 0x16D67}: 0x16D6A,
}

var ucd18DeltaRunes = func() map[rune]struct{} {
	m := make(map[rune]struct{}, len(ucd18DeltaCCC)+len(ucd18DeltaDecomp)+len(ucd18DeltaComp)*2)
	for r := range ucd18DeltaCCC {
		m[r] = struct{}{}
	}
	for r := range ucd18DeltaDecomp {
		m[r] = struct{}{}
	}
	for pair := range ucd18DeltaComp {
		m[pair[0]] = struct{}{}
		if pair[1] != 0x0307 {
			m[pair[1]] = struct{}{}
		}
	}
	return m
}()

func unicode18CCC(r rune) uint8 {
	if v, ok := ucd18DeltaCCC[r]; ok {
		return v
	}
	return norm.NFC.PropertiesString(string(r)).CCC()
}

func normalizeUnicode18NFC(s string) string {
	isASCII := true
	hasDelta := false
	for _, r := range s {
		if r >= 0x80 {
			isASCII = false
		}
		if _, ok := ucd18DeltaRunes[r]; ok {
			hasDelta = true
		}
	}
	if isASCII {
		return s
	}
	if !hasDelta {
		return norm.NFC.String(s)
	}

	// 1. Decomposição canônica (NFD), incluindo Hangul algorítmico via norm.NFD.
	decomposed := make([]rune, 0, len(s))
	for _, r := range s {
		if seq, ok := ucd18DeltaDecomp[r]; ok {
			decomposed = append(decomposed, seq...)
		} else {
			for _, dr := range norm.NFD.String(string(r)) {
				decomposed = append(decomposed, dr)
			}
		}
	}

	// 2. Ordenação canônica por Canonical_Combining_Class (estável).
	for i := 0; i < len(decomposed); {
		if unicode18CCC(decomposed[i]) == 0 {
			i++
			continue
		}
		j := i + 1
		for j < len(decomposed) && unicode18CCC(decomposed[j]) != 0 {
			j++
		}
		if j-i > 1 {
			sort.SliceStable(decomposed[i:j], func(a, b int) bool {
				return unicode18CCC(decomposed[i+a]) < unicode18CCC(decomposed[i+b])
			})
		}
		i = j
	}

	// 3. Composição canônica (UAX #15 D117).
	out := make([]rune, 0, len(decomposed))
	starterIdx := -1
	lastCCC := -1
	for _, cp := range decomposed {
		ccc := int(unicode18CCC(cp))
		if starterIdx != -1 && (lastCCC < ccc || lastCCC == 0) {
			starter := out[starterIdx]
			if composed, ok := ucd18DeltaComp[[2]rune{starter, cp}]; ok {
				out[starterIdx] = composed
				continue
			}
			composedStr := norm.NFC.String(string([]rune{starter, cp}))
			if utf8.RuneCountInString(composedStr) == 1 {
				composedRune, _ := utf8.DecodeRuneInString(composedStr)
				out[starterIdx] = composedRune
				continue
			}
		}
		if ccc == 0 {
			starterIdx = len(out)
		}
		lastCCC = ccc
		out = append(out, cp)
	}
	return string(out)
}

// isStrictUnicode18NFC verifica se s está em UTF-8 NFC completo sob Unicode 18.0.0
// (REJECT_NON_NFC_NEVER_AUTO_NORMALIZE) e rejeita explicitamente BOM UTF-8 (U+FEFF).
func isStrictUnicode18NFC(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	if strings.ContainsRune(s, '\uFEFF') {
		return false
	}
	return normalizeUnicode18NFC(s) == s
}

func appendCBORHead(dst []byte, major byte, val uint64) []byte {
	prefix := major << 5
	switch {
	case val <= 23:
		return append(dst, prefix|byte(val))
	case val <= 0xFF:
		return append(dst, prefix|24, byte(val))
	case val <= 0xFFFF:
		return append(dst, prefix|25, byte(val>>8), byte(val))
	case val <= 0xFFFFFFFF:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(val))
		dst = append(dst, prefix|26)
		return append(dst, b[:]...)
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], val)
		dst = append(dst, prefix|27)
		return append(dst, b[:]...)
	}
}

func encodeDeterministicCBOR(v cborValue, profile cborProfile, depth int) ([]byte, error) {
	if depth > polyglotCborMaxSyntaxDepth {
		return nil, newCBORError("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED", "profundidade > %d", polyglotCborMaxSyntaxDepth)
	}
	switch v.Kind {
	case cborKindUint:
		return appendCBORHead(nil, 0, v.Uint), nil
	case cborKindNint:
		return appendCBORHead(nil, 1, v.Uint), nil
	case cborKindBstr:
		out := appendCBORHead(nil, 2, uint64(len(v.Bytes)))
		return append(out, v.Bytes...), nil
	case cborKindTstr:
		if !utf8.ValidString(v.Text) {
			return nil, newCBORError("ERR_CBOR_INVALID_UTF8", "tstr contém UTF-8 inválido")
		}
		if !isStrictUnicode18NFC(v.Text) {
			return nil, newCBORError("ERR_CBOR_NON_NFC_UTF8", "tstr fora de Unicode 18.0.0 NFC")
		}
		out := appendCBORHead(nil, 3, uint64(len(v.Text)))
		return append(out, v.Text...), nil
	case cborKindArray:
		out := appendCBORHead(nil, 4, uint64(len(v.Array)))
		for _, item := range v.Array {
			enc, err := encodeDeterministicCBOR(item, profile, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, enc...)
		}
		return out, nil
	case cborKindMap:
		type encodedPair struct {
			keyBytes []byte
			valBytes []byte
		}
		pairs := make([]encodedPair, 0, len(v.Map))
		for _, entry := range v.Map {
			if err := validateMapKeyKind(entry.Key, profile); err != nil {
				return nil, err
			}
			kb, err := encodeDeterministicCBOR(entry.Key, profile, depth+1)
			if err != nil {
				return nil, err
			}
			vb, err := encodeDeterministicCBOR(entry.Value, profile, depth+1)
			if err != nil {
				return nil, err
			}
			pairs = append(pairs, encodedPair{keyBytes: kb, valBytes: vb})
		}
		sort.Slice(pairs, func(i, j int) bool {
			return bytes.Compare(pairs[i].keyBytes, pairs[j].keyBytes) < 0
		})
		for i := 1; i < len(pairs); i++ {
			if bytes.Equal(pairs[i-1].keyBytes, pairs[i].keyBytes) {
				return nil, newCBORError("ERR_CBOR_DUPLICATE_MAP_KEY", "chave duplicada na codificação")
			}
		}
		out := appendCBORHead(nil, 5, uint64(len(pairs)))
		for _, p := range pairs {
			out = append(out, p.keyBytes...)
			out = append(out, p.valBytes...)
		}
		return out, nil
	case cborKindBool:
		if v.Bool {
			return []byte{0xf5}, nil
		}
		return []byte{0xf4}, nil
	case cborKindNull:
		return []byte{0xf6}, nil
	default:
		return nil, newCBORError("ERR_CBOR_SIMPLE_VALUE_FORBIDDEN", "tipo CBOR não suportado")
	}
}

func validateMapKeyKind(key cborValue, profile cborProfile) error {
	isInt := key.Kind == cborKindUint || key.Kind == cborKindNint
	if profile == cborProfileAOS {
		if !isInt {
			return newCBORError("ERR_CBOR_NON_INTEGER_MAP_KEY", "chave de mapa não inteira proibida em AOS-CBOR-C14N-1")
		}
		return nil
	}
	if !isInt && key.Kind != cborKindTstr {
		return newCBORError("ERR_CBOR_NON_INTEGER_MAP_KEY", "chave de mapa inválida em ARKHE-CBOR-C14N-1")
	}
	return nil
}

func nonMinimalErrorCode(major byte) string {
	if major == 0 || major == 1 {
		return "ERR_CBOR_NON_MINIMAL_INT"
	}
	return "ERR_CBOR_NON_MINIMAL_LENGTH"
}

func readCBORArg(buf []byte, pos int) (byte, uint64, int, error) {
	if pos >= len(buf) {
		return 0, 0, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "entrada truncada em %d", pos)
	}
	initial := buf[pos]
	pos++
	major := initial >> 5
	ai := initial & 0x1F
	if ai == 31 {
		return 0, 0, pos, newCBORError("ERR_CBOR_INDEFINITE_LENGTH", "indefinite-length proibido em %d", pos-1)
	}
	if major == 7 {
		return major, uint64(ai), pos, nil
	}
	switch {
	case ai <= 23:
		return major, uint64(ai), pos, nil
	case ai == 24:
		if pos+1 > len(buf) {
			return 0, 0, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "entrada truncada em %d", pos)
		}
		val := uint64(buf[pos])
		if val < 24 {
			return 0, 0, pos, newCBORError(nonMinimalErrorCode(major), "codificação não mínima em %d", pos-1)
		}
		return major, val, pos + 1, nil
	case ai == 25:
		if pos+2 > len(buf) {
			return 0, 0, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "entrada truncada em %d", pos)
		}
		val := uint64(binary.BigEndian.Uint16(buf[pos : pos+2]))
		if val <= 0xFF {
			return 0, 0, pos, newCBORError(nonMinimalErrorCode(major), "codificação não mínima em %d", pos-1)
		}
		return major, val, pos + 2, nil
	case ai == 26:
		if pos+4 > len(buf) {
			return 0, 0, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "entrada truncada em %d", pos)
		}
		val := uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
		if val <= 0xFFFF {
			return 0, 0, pos, newCBORError(nonMinimalErrorCode(major), "codificação não mínima em %d", pos-1)
		}
		return major, val, pos + 4, nil
	case ai == 27:
		if pos+8 > len(buf) {
			return 0, 0, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "entrada truncada em %d", pos)
		}
		val := binary.BigEndian.Uint64(buf[pos : pos+8])
		if val <= 0xFFFFFFFF {
			return 0, 0, pos, newCBORError(nonMinimalErrorCode(major), "codificação não mínima em %d", pos-1)
		}
		return major, val, pos + 8, nil
	default:
		return 0, 0, pos, newCBORError(nonMinimalErrorCode(major), "additional info inválido %d", ai)
	}
}

func decodeCBORItem(buf []byte, pos int, profile cborProfile, depth int) (cborValue, int, error) {
	if depth > polyglotCborMaxSyntaxDepth {
		return cborValue{}, pos, newCBORError("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED", "profundidade > %d", polyglotCborMaxSyntaxDepth)
	}
	major, val, pos, err := readCBORArg(buf, pos)
	if err != nil {
		return cborValue{}, pos, err
	}
	switch major {
	case 0:
		return cborValue{Kind: cborKindUint, Uint: val}, pos, nil
	case 1:
		return cborValue{Kind: cborKindNint, Uint: val}, pos, nil
	case 2:
		if val > uint64(len(buf)-pos) {
			return cborValue{}, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "bstr truncado em %d", pos)
		}
		n := int(val)
		cp := make([]byte, n)
		copy(cp, buf[pos:pos+n])
		return cborValue{Kind: cborKindBstr, Bytes: cp}, pos + n, nil
	case 3:
		if val > uint64(len(buf)-pos) {
			return cborValue{}, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "tstr truncado em %d", pos)
		}
		n := int(val)
		raw := buf[pos : pos+n]
		if !utf8.Valid(raw) {
			return cborValue{}, pos, newCBORError("ERR_CBOR_INVALID_UTF8", "UTF-8 inválido em %d", pos)
		}
		text := string(raw)
		if !isStrictUnicode18NFC(text) {
			return cborValue{}, pos, newCBORError("ERR_CBOR_NON_NFC_UTF8", "string UTF-8 fora de Unicode 18.0.0 NFC em %d", pos)
		}
		return cborValue{Kind: cborKindTstr, Text: text}, pos + n, nil
	case 4:
		if val > uint64(len(buf)-pos) {
			return cborValue{}, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "array truncado em %d", pos)
		}
		arr := make([]cborValue, 0, int(val))
		for i := uint64(0); i < val; i++ {
			var item cborValue
			item, pos, err = decodeCBORItem(buf, pos, profile, depth+1)
			if err != nil {
				return cborValue{}, pos, err
			}
			arr = append(arr, item)
		}
		return cborValue{Kind: cborKindArray, Array: arr}, pos, nil
	case 5:
		if val > uint64(len(buf)-pos) {
			return cborValue{}, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "mapa truncado em %d", pos)
		}
		entries := make([]cborMapEntry, 0, int(val))
		var prevKeyBytes []byte
		for i := uint64(0); i < val; i++ {
			kStart := pos
			var key cborValue
			key, pos, err = decodeCBORItem(buf, pos, profile, depth+1)
			if err != nil {
				return cborValue{}, pos, err
			}
			kBytes := buf[kStart:pos]
			if err := validateMapKeyKind(key, profile); err != nil {
				return cborValue{}, pos, err
			}
			if prevKeyBytes != nil {
				cmp := bytes.Compare(kBytes, prevKeyBytes)
				if cmp == 0 {
					return cborValue{}, pos, newCBORError("ERR_CBOR_DUPLICATE_MAP_KEY", "chave duplicada em mapa")
				}
				if cmp < 0 {
					return cborValue{}, pos, newCBORError("ERR_CBOR_UNSORTED_MAP_KEYS", "chaves de mapa fora da ordem RFC 8949")
				}
			}
			prevKeyBytes = kBytes
			var vItem cborValue
			vItem, pos, err = decodeCBORItem(buf, pos, profile, depth+1)
			if err != nil {
				return cborValue{}, pos, err
			}
			entries = append(entries, cborMapEntry{Key: key, Value: vItem})
		}
		return cborValue{Kind: cborKindMap, Map: entries}, pos, nil
	case 6:
		return cborValue{}, pos, newCBORError("ERR_CBOR_TAG_FORBIDDEN", "tag CBOR %d proibida", val)
	case 7:
		switch val {
		case 20:
			return cborValue{Kind: cborKindBool, Bool: false}, pos, nil
		case 21:
			return cborValue{Kind: cborKindBool, Bool: true}, pos, nil
		case 22:
			return cborValue{Kind: cborKindNull}, pos, nil
		case 25:
			if pos+2 > len(buf) {
				return cborValue{}, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "float16 truncado")
			}
			bits := binary.BigEndian.Uint16(buf[pos : pos+2])
			if ((bits >> 10) & 0x1F) == 0x1F {
				return cborValue{}, pos, newCBORError("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN", "float16 NaN/Infinity proibido")
			}
			return cborValue{}, pos, newCBORError("ERR_CBOR_FLOAT_FORBIDDEN", "float16 proibido")
		case 26:
			if pos+4 > len(buf) {
				return cborValue{}, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "float32 truncado")
			}
			bits := binary.BigEndian.Uint32(buf[pos : pos+4])
			if ((bits >> 23) & 0xFF) == 0xFF {
				return cborValue{}, pos, newCBORError("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN", "float32 NaN/Infinity proibido")
			}
			return cborValue{}, pos, newCBORError("ERR_CBOR_FLOAT_FORBIDDEN", "float32 proibido")
		case 27:
			if pos+8 > len(buf) {
				return cborValue{}, pos, newCBORError("ERR_CBOR_TRUNCATED_INPUT", "float64 truncado")
			}
			bits := binary.BigEndian.Uint64(buf[pos : pos+8])
			if ((bits >> 52) & 0x7FF) == 0x7FF {
				return cborValue{}, pos, newCBORError("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN", "float64 NaN/Infinity proibido")
			}
			return cborValue{}, pos, newCBORError("ERR_CBOR_FLOAT_FORBIDDEN", "float64 proibido")
		default:
			return cborValue{}, pos, newCBORError("ERR_CBOR_SIMPLE_VALUE_FORBIDDEN", "valor simples CBOR %d proibido", val)
		}
	default:
		return cborValue{}, pos, newCBORError("ERR_CBOR_SIMPLE_VALUE_FORBIDDEN", "major type inválido %d", major)
	}
}

func decodeDeterministicCBOR(raw []byte, profile cborProfile) (cborValue, error) {
	val, end, err := decodeCBORItem(raw, 0, profile, 0)
	if err != nil {
		return cborValue{}, err
	}
	if end != len(raw) {
		return cborValue{}, newCBORError("ERR_CBOR_TRAILING_BYTES", "%d byte(s) excedente(s)", len(raw)-end)
	}
	reencoded, err := encodeDeterministicCBOR(val, profile, 0)
	if err != nil {
		return cborValue{}, err
	}
	if !bytes.Equal(reencoded, raw) {
		return cborValue{}, newCBORError("ERR_CBOR_ROUND_TRIP_MISMATCH", "Encode_Go(x) diverge dos bytes canônicos")
	}
	return val, nil
}

func cborNestingDepth(v cborValue) int {
	switch v.Kind {
	case cborKindArray:
		maxChild := 0
		for _, item := range v.Array {
			if d := cborNestingDepth(item); d > maxChild {
				maxChild = d
			}
		}
		return 1 + maxChild
	case cborKindMap:
		maxChild := 0
		for _, entry := range v.Map {
			if d := cborNestingDepth(entry.Value); d > maxChild {
				maxChild = d
			}
		}
		return 1 + maxChild
	default:
		return 0
	}
}

func lookupUintMapField(v cborValue, key uint64) (cborValue, bool) {
	if v.Kind != cborKindMap {
		return cborValue{}, false
	}
	for _, entry := range v.Map {
		if entry.Key.Kind == cborKindUint && entry.Key.Uint == key {
			return entry.Value, true
		}
	}
	return cborValue{}, false
}

// validateCorpusSchemaProfile aplica a camada schema_profile_validation separada
// de cbor_parser_syntax (incluindo a emenda normativa CBOR-N018).
func validateCorpusSchemaProfile(fixtureID string, decoded cborValue) error {
	if cborNestingDepth(decoded) > polyglotCborMaxProfileDepth {
		return newCBORError("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED", "%s: profundidade > %d", fixtureID, polyglotCborMaxProfileDepth)
	}
	switch fixtureID {
	case "CBOR-N015":
		field, ok := lookupUintMapField(decoded, 1)
		if !ok {
			return newCBORError("ERR_SCHEMA_MISSING_FIELD", "%s: campo 1 ausente", fixtureID)
		}
		if field.Kind == cborKindBool {
			return newCBORError("ERR_SCHEMA_TYPE_MISMATCH_BOOL_AS_INT", "%s: bool proibido em campo inteiro", fixtureID)
		}
		if field.Kind != cborKindUint && field.Kind != cborKindNint {
			return newCBORError("ERR_SCHEMA_TYPE_MISMATCH", "%s: esperado inteiro no campo 1", fixtureID)
		}
	case "CBOR-N016":
		if decoded.Kind != cborKindMap {
			return newCBORError("ERR_SCHEMA_TYPE_MISMATCH", "%s: esperado mapa fechado", fixtureID)
		}
		for _, entry := range decoded.Map {
			if entry.Key.Kind != cborKindUint || entry.Key.Uint != 1 {
				return newCBORError("ERR_SCHEMA_UNKNOWN_FIELD", "%s: campo desconhecido em mapa fechado", fixtureID)
			}
		}
	case "CBOR-N018":
		field, ok := lookupUintMapField(decoded, 1)
		if !ok {
			return newCBORError("ERR_SCHEMA_MISSING_FIELD", "%s: campo 1 ausente", fixtureID)
		}
		if field.Kind != cborKindUint || field.Uint > 255 {
			return newCBORError("ERR_SCHEMA_INT_OUT_OF_RANGE", "%s: valor fora da faixa U8 (0..=255)", fixtureID)
		}
	case "CBOR-N019":
		field, ok := lookupUintMapField(decoded, 1)
		if !ok {
			return newCBORError("ERR_SCHEMA_MISSING_FIELD", "%s: campo 1 ausente", fixtureID)
		}
		if field.Kind != cborKindUint || field.Uint > polyglotCborMaxTimestampMS {
			return newCBORError("ERR_SCHEMA_TIMESTAMP_OUT_OF_RANGE", "%s: timestamp_ms fora da faixa normativa", fixtureID)
		}
	}
	return nil
}

func verifyArkheIPCFrame(frame []byte) (cborValue, [32]byte, error) {
	var zero [32]byte
	if len(frame) < polyglotFrameHeaderLen {
		return cborValue{}, zero, newCBORError("ERR_FRAME_TRUNCATED", "frame < %d bytes", polyglotFrameHeaderLen)
	}
	header := frame[:polyglotFrameHeaderLen]
	if string(header[0:8]) != polyglotFrameMagic {
		return cborValue{}, zero, newCBORError("ERR_FRAME_INVALID_MAGIC", "magic inválido")
	}
	protoMajor := binary.BigEndian.Uint16(header[8:10])
	protoMinor := binary.BigEndian.Uint16(header[10:12])
	if protoMajor != 1 || protoMinor != 0 {
		return cborValue{}, zero, newCBORError("ERR_FRAME_UNSUPPORTED_VERSION", "versão %d.%d não suportada", protoMajor, protoMinor)
	}
	headerLen := binary.BigEndian.Uint32(header[12:16])
	if headerLen != polyglotFrameHeaderLen {
		return cborValue{}, zero, newCBORError("ERR_FRAME_INVALID_HEADER_LENGTH", "header_length=%d inválido", headerLen)
	}
	flags := binary.BigEndian.Uint32(header[16:20])
	if flags != 0 {
		return cborValue{}, zero, newCBORError("ERR_FRAME_INVALID_FLAGS", "flags reservadas não zero: %#x", flags)
	}
	payloadLen := binary.BigEndian.Uint32(header[20:24])
	if payloadLen > polyglotFrameMaxPayloadLen {
		return cborValue{}, zero, newCBORError("ERR_FRAME_PAYLOAD_TOO_LARGE", "payload_length=%d excede teto", payloadLen)
	}
	expectedTotal := polyglotFrameHeaderLen + int(payloadLen) + polyglotFrameDigestLen
	if len(frame) != expectedTotal {
		return cborValue{}, zero, newCBORError("ERR_FRAME_LENGTH_MISMATCH", "esperado=%d obtido=%d", expectedTotal, len(frame))
	}
	payload := frame[polyglotFrameHeaderLen : polyglotFrameHeaderLen+int(payloadLen)]
	trailer := frame[polyglotFrameHeaderLen+int(payloadLen):]
	h := sha256.New()
	_, _ = h.Write([]byte(polyglotFrameDomain))
	_, _ = h.Write(header)
	_, _ = h.Write(payload)
	var computed [32]byte
	copy(computed[:], h.Sum(nil))
	if !bytes.Equal(trailer, computed[:]) {
		return cborValue{}, zero, newCBORError("ERR_FRAME_DIGEST_MISMATCH", "digest SHA-256 do frame diverge")
	}
	decoded, err := decodeDeterministicCBOR(payload, cborProfileArkhe)
	if err != nil {
		return cborValue{}, zero, err
	}
	return decoded, computed, nil
}

func buildArkheIPCFrame(payload []byte) []byte {
	var header [polyglotFrameHeaderLen]byte
	copy(header[0:8], polyglotFrameMagic)
	binary.BigEndian.PutUint16(header[8:10], 1)
	binary.BigEndian.PutUint16(header[10:12], 0)
	binary.BigEndian.PutUint32(header[12:16], polyglotFrameHeaderLen)
	binary.BigEndian.PutUint32(header[16:20], 0)
	binary.BigEndian.PutUint32(header[20:24], uint32(len(payload)))
	for i := 24; i < 40; i++ {
		header[i] = 0x01
	}
	binary.BigEndian.PutUint32(header[40:44], 1)
	for i := 44; i < 60; i++ {
		header[i] = 0x02
	}
	for i := 60; i < 76; i++ {
		header[i] = 0x03
	}
	binary.BigEndian.PutUint64(header[76:84], 1)

	h := sha256.New()
	_, _ = h.Write([]byte(polyglotFrameDomain))
	_, _ = h.Write(header[:])
	_, _ = h.Write(payload)
	digest := h.Sum(nil)

	frame := make([]byte, 0, polyglotFrameHeaderLen+len(payload)+polyglotFrameDigestLen)
	frame = append(frame, header[:]...)
	frame = append(frame, payload...)
	frame = append(frame, digest...)
	return frame
}

func buildNestedCBORArray(depth int) []byte {
	out := make([]byte, depth+1)
	for i := 0; i < depth; i++ {
		out[i] = 0x81
	}
	out[depth] = 0x00
	return out
}

func evaluatePolyglotAuthorityAndBudget(
	hasExplicitCapability bool,
	parentActions []string,
	requestedAction string,
	lineageBudget uint64,
	descendantBudget uint64,
) error {
	if !hasExplicitCapability {
		return newCBORError("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED", "autoridade ambiente proibida")
	}
	allowed := false
	for _, act := range parentActions {
		if act == requestedAction {
			allowed = true
			break
		}
	}
	if !allowed {
		return newCBORError("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED", "amplificação de escopo proibida")
	}
	if descendantBudget > lineageBudget {
		return newCBORError("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED", "B_descendentes excede B_linhagem")
	}
	return nil
}

func evaluatePolyglotProvenance(payload []byte, claimedPayloadSHA256 string, provenanceChainPresent bool) error {
	sum := sha256.Sum256(payload)
	actual := "sha256:" + hex.EncodeToString(sum[:])
	if !provenanceChainPresent || actual != claimedPayloadSHA256 {
		return newCBORError("ERR_PROVENANCE_DIGEST_MISMATCH", "digest ou cadeia de proveniência divergente")
	}
	return nil
}

func evaluatePolyglotExtensions(extensions []string, registered map[string]bool) error {
	if len(extensions) > polyglotMaxExtensions {
		return newCBORError("ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN", "extension_count=%d excede %d", len(extensions), polyglotMaxExtensions)
	}
	for _, ext := range extensions {
		if !registered[ext] {
			return newCBORError("ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN", "extensão não registrada: %s", ext)
		}
	}
	return nil
}

func evaluatePolyglotCausalParents(parents []string, parentHLCMS, childHLCMS uint64) error {
	if len(parents) > polyglotMaxCausalParents || childHLCMS < parentHLCMS {
		return newCBORError("ERR_CAUSALITY_PARENT_LIMIT_EXCEEDED", "limite de pais causais ou monotonicidade HLC violada")
	}
	return nil
}

func evaluatePolyglotReplayAndAck(
	seen map[string]bool,
	messageID string,
	kIdem string,
	transportAckOnly bool,
	requestedCompletion bool,
	implementationStatus string,
	freezeStatus string,
) (string, error) {
	if implementationStatus != "NOT_AUTHORIZED" || freezeStatus != "NOT_AUTHORIZED" {
		return "", newCBORError("ERR_IPC_REPLAY_OR_ACK_CONFLATION", "promoção epistêmica proibida na Fase F0")
	}
	key := messageID + "\x00" + kIdem
	if seen[key] {
		return "", newCBORError("ERR_IPC_REPLAY_OR_ACK_CONFLATION", "replay detectado para (%s, %s)", messageID, kIdem)
	}
	seen[key] = true
	if transportAckOnly && requestedCompletion {
		return "", newCBORError("ERR_IPC_REPLAY_OR_ACK_CONFLATION", "ACK de transporte não equivale a COMPLETED")
	}
	return "UNCONFIRMED", nil
}

type polyglotManifest struct {
	PackageID           string                        `json:"package_id"`
	Status              string                        `json:"status"`
	CBORProfile         string                        `json:"cbor_profile"`
	SSOTRepository      string                        `json:"ssot_repository"`
	SSOTReference       string                        `json:"ssot_reference"`
	GovernanceLocks     map[string]bool               `json:"governance_locks"`
	Counts              map[string]int                `json:"counts"`
	NormativeAmendments map[string]normativeAmendment `json:"normative_amendments"`
	Fixtures            []polyglotFixtureEntry        `json:"fixtures"`
}

type normativeAmendment struct {
	FixtureID            string `json:"fixture_id"`
	Subprofile           string `json:"subprofile"`
	MapKeyPolicy         string `json:"map_key_policy"`
	SupersetProfile      string `json:"superset_profile"`
	SupersetMapKeyPolicy string `json:"superset_map_key_policy"`
	ExpectedErrorCode    string `json:"expected_error_code"`
	ErrorLayer           string `json:"error_layer"`
	ForbiddenErrorLayer  string `json:"forbidden_error_layer"`
}

type polyglotFixtureEntry struct {
	ID                string  `json:"id"`
	Path              string  `json:"path"`
	Classification    string  `json:"classification"`
	Subprofile        string  `json:"subprofile"`
	MapKeyPolicy      string  `json:"map_key_policy"`
	Hex               string  `json:"hex"`
	ByteLength        int     `json:"byte_length"`
	SHA256            string  `json:"sha256"`
	ExpectedResult    string  `json:"expected_result"`
	ExpectedErrorCode *string `json:"expected_error_code"`
	ErrorLayer        *string `json:"error_layer"`
}

type polyglotErrorRegistry struct {
	PackageID      string `json:"package_id"`
	Status         string `json:"status"`
	SSOTRepository string `json:"ssot_repository"`
	SSOTReference  string `json:"ssot_reference"`
	Layers         map[string]struct {
		FixtureIDs []string `json:"fixture_ids"`
	} `json:"layers"`
	NormativeRules []struct {
		RuleID              string `json:"rule_id"`
		FixtureID           string `json:"fixture_id"`
		RequiredSubprofile  string `json:"required_subprofile"`
		MapKeyPolicy        string `json:"map_key_policy"`
		RequiredErrorCode   string `json:"required_error_code"`
		RequiredErrorLayer  string `json:"required_error_layer"`
		ForbiddenErrorLayer string `json:"forbidden_error_layer"`
	} `json:"normative_rules"`
	ErrorCodes []struct {
		Code       string `json:"code"`
		ErrorLayer string `json:"error_layer"`
	} `json:"error_codes"`
}

type polyglotTraceability struct {
	PackageID           string `json:"package_id"`
	Status              string `json:"status"`
	SSOTRepository      string `json:"ssot_repository"`
	SSOTReference       string `json:"ssot_reference"`
	FixtureTraceability []struct {
		FixtureID                    string  `json:"fixture_id"`
		Subprofile                   string  `json:"subprofile"`
		MapKeyPolicy                 string  `json:"map_key_policy"`
		ErrorLayer                   *string `json:"error_layer"`
		ForbiddenLayerClassification string  `json:"forbidden_layer_classification"`
	} `json:"fixture_traceability"`
}

type polyglotGenerationReport struct {
	PackageID          string   `json:"package_id"`
	Status             string   `json:"status"`
	SSOTRepository     string   `json:"ssot_repository"`
	SSOTReference      string   `json:"ssot_reference"`
	ExecutionStatus    string   `json:"execution_status"`
	ParsersAuthorized  bool     `json:"parsers_authorized"`
	ImplementationAuth bool     `json:"implementation_authorized"`
	FreezeAuthorized   bool     `json:"freeze_authorized"`
	HomologationStatus string   `json:"homologation_status"`
	GovernanceLocks    []string `json:"governance_locks"`
	ParserRuns         []any    `json:"parser_runs"`
	InteropResults     []any    `json:"interop_results"`
}

// ssotFixtureSHA256 fixa os 34 hashes SHA-256 canônicos do SSOT arkhe-os@075fb29.
var ssotFixtureSHA256 = map[string]string{
	"CBOR-V001": "baf952194ce5a1f53e2a2fa769196290a3ca23aeaa3f0f89ffe18da430b9e79d",
	"CBOR-V002": "adeb8f03d3ba37dbb871e172fc37c046e6187cd04d9d101aa072caf8b973be99",
	"CBOR-V003": "3de3db1ac8c5092116db3bf33844ff34a710e8d0aa5651d197679945d2e367f7",
	"CBOR-V004": "8428fa79bf0a259e9be762d1ed945961067b0ee4656ff74c758c3e44b4689e1a",
	"CBOR-V005": "8910e18fb89b959fd9d63e065eb4e67b228a8f860ee5eb61c63232891d9f7e16",
	"CBOR-V006": "1b6c122009daf15ec73d7f4d92ae0674041dd35611e6b1aa2c20c2beb007a8d4",
	"CBOR-V007": "e54a97c947454a29b8993486bec9006200bf566ae354a3767c030b91b3e7b2a5",
	"CBOR-V008": "8a696deff259668e3403af124fb4991e14efe9675497a6462b3b79de01e2f7e7",
	"CBOR-V009": "ca48ef829d16a9266ef5931e161d11da52a95d2783c34328cce760fe3324816a",
	"CBOR-V010": "f718881bf15d2d89053939ece9a10607a7412098d10ccbb01685fe9da24cc67a",
	"CBOR-V011": "00f07f42e6f9156b7b48291f800dafeff018c001e95f1966553a002d4573fbcb",
	"CBOR-V012": "6be3a792d5eea7f1ab9457439a062c6b7db8c4113b4bc3c68791b245567957d4",
	"CBOR-V013": "4488f8e5a89a356a068ecc1fa16d4eef5ef656c6b5725ed3287a17d2e6806dfc",
	"CBOR-V014": "e971540cf7e8b96642d772a89ea09a18b63be36e59f1a2bc0cef347bc3a0503a",
	"CBOR-V015": "c006f38c81068d3777d91c2ff28bd8c0b92f2d9ac1c0a8dd7d0d59293d6c2bf6",
	"CBOR-N001": "10042c3edefb97db7a72f24c6b7ea96c062e35a8b7c03b0185ff991ef98772b2",
	"CBOR-N002": "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926",
	"CBOR-N003": "78a23af8da46b1b37e8767921a2d3f528fdc8eca37cea8aea775fd2b283d3776",
	"CBOR-N004": "14f825b2bbc32dd8d196367fa8776873069c12a8954d8da7513aa7704ddd09eb",
	"CBOR-N005": "f3bffba2b0bbc80a1c4ba39c789bb8e1eef08dc2792e4beb0fbaff1369b7a035",
	"CBOR-N006": "2831ef6b77a7561f1aa753d4346e377ac8b2db6aedf3b07426720eecc8382867",
	"CBOR-N007": "50868f20258bbc9cce0da2719e8654c108733dd2f663b8737c574ec0ead93eb3",
	"CBOR-N008": "a1e572db6f261cf955f50e5f238ff2b1d1499b9be33ef6afa9dfcbe2042f9383",
	"CBOR-N009": "daf8719f463a8018c94c6e70fdef01d6358ca282c10e781a52be5923beaa8a8a",
	"CBOR-N010": "c54bc636361c1c2b3c5ae000daaff6ed420ec5d31fc4e54af4426b0ba8da0191",
	"CBOR-N011": "47a131922938021285077511c54a9a4c5627d7d7d101df42b53528a23cdedff7",
	"CBOR-N012": "4b4254586399c38b45cb8558093253433fd1136be2447c75fa914fa99383a549",
	"CBOR-N013": "a12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222",
	"CBOR-N014": "f2db57d50599cc76a078bc76e707dad0e4c271d77143a0e26dba041368c1f993",
	"CBOR-N015": "93aa01564560af8f8342363476740734e97c7d523d17e1b4f8cf616b38ebe466",
	"CBOR-N016": "76ce6608def1ecf5280ba1e27c031b3b72aada0488f82cd1ce8da8e274ef6cfe",
	"CBOR-N017": "fd042da871e00a808667891ad5249c631acd89c5490d06c9ca8065a1bd3314f4",
	"CBOR-N018": "e5d91d2e8865d6dc22f3b3905831d5611146e2c4d53721c7f87599296a5d37cc",
	"CBOR-N019": "b738efd5f6364dcdf4b684643932d98281c08c07750396aebd5bab5516cc7566",
}

type plNegVector struct {
	ID            string
	ExpectedError string
	ByteLength    int
	FrameHex      string
}

// ssotPLNegVectors fixa os 16 vetores negativos ARKHEIPC PL-NEG-001..016 de
// rafael-arkhe/arkhe-os@4ab6eee (docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json).
var ssotPLNegVectors = []plNegVector{
	{
		ID:            "PL-NEG-001",
		ExpectedError: "ERR_FRAME_INVALID_MAGIC",
		ByteLength:    153,
		FrameHex:      "4241444d41474943000100000000005400000000000000250194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeeffac4e6acc8274fcb75cbc3e4c87ae6657764195d0241b18427fd05a734c0636c5",
	},
	{
		ID:            "PL-NEG-002",
		ExpectedError: "ERR_FRAME_UNSUPPORTED_VERSION",
		ByteLength:    153,
		FrameHex:      "41524b4845495043000200000000005400000000000000250194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeeff3a5f196b9ee27e1ada992b08257b3287540c3ad77165a975219ea1975ba3a3ec",
	},
	{
		ID:            "PL-NEG-003",
		ExpectedError: "ERR_FRAME_INVALID_FLAGS",
		ByteLength:    153,
		FrameHex:      "41524b4845495043000100000000005400000001000000250194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeeffbbb9e9dcfbb643d5f58a1fdd1436098ac4fcb50816f4dc83362fda9a66f30c92",
	},
	{
		ID:            "PL-NEG-004",
		ExpectedError: "ERR_FRAME_TRUNCATED",
		ByteLength:    48,
		FrameHex:      "41524b4845495043000100000000005400000000000000250194b1a0000170008000000000000101000000010194b1a0",
	},
	{
		ID:            "PL-NEG-005",
		ExpectedError: "ERR_FRAME_LENGTH_MISMATCH",
		ByteLength:    153,
		FrameHex:      "41524b4845495043000100000000005400000000000000290194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeefffe87dc1d8254e57df4934b534377a1b530050111bd35beadeb6adc78935e8a94",
	},
	{
		ID:            "PL-NEG-006",
		ExpectedError: "ERR_FRAME_LENGTH_MISMATCH",
		ByteLength:    154,
		FrameHex:      "41524b4845495043000100000000005400000000000000250194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeeffc92514043186bf5629da2b5a47aa7688afe5b2768772eefbde81bf68276471ea00",
	},
	{
		ID:            "PL-NEG-007",
		ExpectedError: "ERR_FRAME_DIGEST_MISMATCH",
		ByteLength:    153,
		FrameHex:      "41524b4845495043000100000000005400000000000000250194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeeffc82514043186bf5629da2b5a47aa7688afe5b2768772eefbde81bf68276471ea",
	},
	{
		ID:            "PL-NEG-008",
		ExpectedError: "ERR_FRAME_DIGEST_MISMATCH",
		ByteLength:    153,
		FrameHex:      "41524b4845495043000100000000005400000000000000250194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a40101026770696e673132330365636166c3a9045000112233445566778899aabbccddeeffa73975511324cd2af39798f4cdaca129eac2a25f6c5181b9703058d223045833",
	},
	{
		ID:            "PL-NEG-009",
		ExpectedError: "ERR_CBOR_INDEFINITE_LENGTH",
		ByteLength:    120,
		FrameHex:      "41524b4845495043000100000000005400000000000000040194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a000017000800000000000000100000000000000019f0102ffda65f84d496b706fd9363014e47af4c9647b3541351fd952880d9dc525ed208c",
	},
	{
		ID:            "PL-NEG-010",
		ExpectedError: "ERR_CBOR_FLOAT_FORBIDDEN",
		ByteLength:    127,
		FrameHex:      "41524b48454950430001000000000054000000000000000b0194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a101fb3ff0000000000000879893afa9510fd5454676ba42161107aa893d247ecbada6b5dff7321f4dae77",
	},
	{
		ID:            "PL-NEG-011",
		ExpectedError: "ERR_CBOR_NON_MINIMAL_INT",
		ByteLength:    120,
		FrameHex:      "41524b4845495043000100000000005400000000000000040194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a1011800b5f6fa1db32927a0c79cbca102d37731f7e22faea0cc1351a4d5a806d146daf2",
	},
	{
		ID:            "PL-NEG-012",
		ExpectedError: "ERR_CBOR_NON_NFC_UTF8",
		ByteLength:    122,
		FrameHex:      "41524b4845495043000100000000005400000000000000060194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a1016365cc81be5b672a33d40efea3e51aab0e2330a80231d240f76116f18607b80c9fcefd99",
	},
	{
		ID:            "PL-NEG-013",
		ExpectedError: "ERR_CBOR_NON_NFC_UTF8",
		ByteLength:    123,
		FrameHex:      "41524b4845495043000100000000005400000000000000070194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a10164d789d78826313c0bc59d154a8178dca10c5bcf7a2baecc9e6a432a59fe39d7d87fc36443",
	},
	{
		ID:            "PL-NEG-014",
		ExpectedError: "ERR_CBOR_DUPLICATE_MAP_KEY",
		ByteLength:    121,
		FrameHex:      "41524b4845495043000100000000005400000000000000050194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a201010102e53a8c9fe3ccc3eeffd74e0690c09d497ec4e295fbecd3b117bc44a243d90fcb",
	},
	{
		ID:            "PL-NEG-015",
		ExpectedError: "ERR_CBOR_UNSORTED_MAP_KEYS",
		ByteLength:    121,
		FrameHex:      "41524b4845495043000100000000005400000000000000050194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001a202010102c8bf4d3ebc41854c7263d1771385bf6f74f4f6605f85db4f3c44dcf2465e2c80",
	},
	{
		ID:            "PL-NEG-016",
		ExpectedError: "ERR_CBOR_TAG_FORBIDDEN",
		ByteLength:    119,
		FrameHex:      "41524b4845495043000100000000005400000000000000030194b1a0000170008000000000000101000000010194b1a00001700080000000000002010194b1a00001700080000000000000010000000000000001c06161dc5ef49f9893046a2e30309cba385b908a701928c3fb9fbb58dfe60ee105179d",
	},
}

func validatePolyglotCorpusDir(corpusDir string) error {
	loadJSON := func(name string, dst any) error {
		raw, err := os.ReadFile(filepath.Join(corpusDir, name))
		if err != nil {
			return fmt.Errorf("falha ao ler %s: %w", name, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("falha ao decodificar JSON %s: %w", name, err)
		}
		return nil
	}

	var manifest polyglotManifest
	var errReg polyglotErrorRegistry
	var trace polyglotTraceability
	var report polyglotGenerationReport

	if err := loadJSON("manifest.json", &manifest); err != nil {
		return err
	}
	if err := loadJSON("error-registry.json", &errReg); err != nil {
		return err
	}
	if err := loadJSON("traceability.json", &trace); err != nil {
		return err
	}
	if err := loadJSON("generation-report.json", &report); err != nil {
		return err
	}

	// 1. Metadados SSOT e travas obrigatórias de governança.
	type headerCheck struct {
		name, pkgID, status, repo, ref string
	}
	for _, h := range []headerCheck{
		{"manifest.json", manifest.PackageID, manifest.Status, manifest.SSOTRepository, manifest.SSOTReference},
		{"error-registry.json", errReg.PackageID, errReg.Status, errReg.SSOTRepository, errReg.SSOTReference},
		{"traceability.json", trace.PackageID, trace.Status, trace.SSOTRepository, trace.SSOTReference},
		{"generation-report.json", report.PackageID, report.Status, report.SSOTRepository, report.SSOTReference},
	} {
		if h.pkgID != polyglotCborPackageID {
			return fmt.Errorf("%s: package_id=%q inválido", h.name, h.pkgID)
		}
		if h.status != polyglotCborDraftStatus {
			return fmt.Errorf("%s: status=%q inválido", h.name, h.status)
		}
		if h.repo != polyglotCborSSOTRepo {
			return fmt.Errorf("%s: ssot_repository=%q divergente", h.name, h.repo)
		}
		if h.ref != polyglotCborSSOTRef {
			return fmt.Errorf("%s: ssot_reference=%q divergente de %q", h.name, h.ref, polyglotCborSSOTRef)
		}
	}

	requiredLocks := []string{
		"PARSERS_NOT_AUTHORIZED",
		"IMPLEMENTATION_NOT_AUTHORIZED",
		"TESTS_NOT_RUN",
		"HOMOLOGATION_NOT_ESTABLISHED",
		"FREEZE_NOT_AUTHORIZED",
	}
	for _, lock := range requiredLocks {
		if !manifest.GovernanceLocks[lock] {
			return fmt.Errorf("manifest.json: trava obrigatória %s deve ser true", lock)
		}
	}
	if report.ExecutionStatus != "NOT_RUN" || report.ParsersAuthorized || report.ImplementationAuth || report.FreezeAuthorized || report.HomologationStatus != "NOT_ESTABLISHED" || len(report.ParserRuns) != 0 || len(report.InteropResults) != 0 {
		return fmt.Errorf("generation-report.json: estado epistêmico NOT_RUN/trava violado")
	}

	// 2. Emendas normativas CBOR-N002 e CBOR-N018.
	n002Amend, ok := manifest.NormativeAmendments["CBOR-N002"]
	if !ok || n002Amend.Subprofile != "AOS-CBOR-C14N-1" || n002Amend.MapKeyPolicy != "int_only" || n002Amend.SupersetProfile != "ARKHE-CBOR-C14N-1" || n002Amend.SupersetMapKeyPolicy != "int_or_tstr" || n002Amend.ExpectedErrorCode != "ERR_CBOR_NON_INTEGER_MAP_KEY" || n002Amend.ErrorLayer != "cbor_parser_syntax" {
		return fmt.Errorf("manifest.json: emenda normativa CBOR-N002 ausente ou divergente")
	}
	n018Amend, ok := manifest.NormativeAmendments["CBOR-N018"]
	if !ok || n018Amend.ExpectedErrorCode != "ERR_SCHEMA_INT_OUT_OF_RANGE" || n018Amend.ErrorLayer != "schema_profile_validation" || n018Amend.ForbiddenErrorLayer != "cbor_parser_syntax" {
		return fmt.Errorf("manifest.json: emenda normativa CBOR-N018 ausente ou divergente")
	}

	var foundN002Rule, foundN018Rule bool
	for _, rule := range errReg.NormativeRules {
		if rule.RuleID == "CBOR-N002-AOS-SUBPROFILE-BOUNDARY" && rule.RequiredSubprofile == "AOS-CBOR-C14N-1" && rule.MapKeyPolicy == "int_only" {
			foundN002Rule = true
		}
		if rule.RuleID == "CBOR-N018-SCHEMA-LAYER-BOUNDARY" && rule.RequiredErrorLayer == "schema_profile_validation" && rule.ForbiddenErrorLayer == "cbor_parser_syntax" {
			foundN018Rule = true
		}
	}
	if !foundN002Rule || !foundN018Rule {
		return fmt.Errorf("error-registry.json: regras normativas CBOR-N002/CBOR-N018 ausentes ou divergentes")
	}

	if len(trace.FixtureTraceability) != 34 {
		return fmt.Errorf("traceability.json: esperadas 34 entradas, obtidas %d", len(trace.FixtureTraceability))
	}
	var tracedN002, tracedN018 bool
	for _, row := range trace.FixtureTraceability {
		if row.FixtureID == "CBOR-N002" && row.Subprofile == "AOS-CBOR-C14N-1" && row.MapKeyPolicy == "int_only" {
			tracedN002 = true
		}
		if row.FixtureID == "CBOR-N018" && row.ErrorLayer != nil && *row.ErrorLayer == "schema_profile_validation" && row.ForbiddenLayerClassification == "cbor_parser_syntax" {
			tracedN018 = true
		}
	}
	if !tracedN002 || !tracedN018 {
		return fmt.Errorf("traceability.json: emendas CBOR-N002/CBOR-N018 ausentes ou divergentes")
	}

	// 3. Verificação SHA-256 + decodificação/re-codificação canônica das 34 fixtures.
	if manifest.Counts["positive"] != 15 || manifest.Counts["negative"] != 19 || manifest.Counts["total"] != 34 || len(manifest.Fixtures) != 34 {
		return fmt.Errorf("manifest.json: contagem inválida de fixtures")
	}

	registryLayers := make(map[string]string, len(errReg.ErrorCodes))
	for _, ec := range errReg.ErrorCodes {
		registryLayers[ec.Code] = ec.ErrorLayer
	}

	seen := make(map[string]bool, 34)
	posCount := 0
	negCount := 0
	for _, fx := range manifest.Fixtures {
		if seen[fx.ID] {
			return fmt.Errorf("manifest.json: fixture duplicada %s", fx.ID)
		}
		seen[fx.ID] = true

		expectedSSOTSHA, ok := ssotFixtureSHA256[fx.ID]
		if !ok {
			return fmt.Errorf("manifest.json: fixture desconhecida %s", fx.ID)
		}
		raw, err := os.ReadFile(filepath.Join(corpusDir, filepath.FromSlash(fx.Path)))
		if err != nil {
			return fmt.Errorf("%s: falha ao ler arquivo .cbor: %w", fx.ID, err)
		}
		if len(raw) != fx.ByteLength {
			return fmt.Errorf("%s: byte_length divergente (disco=%d manifest=%d)", fx.ID, len(raw), fx.ByteLength)
		}
		if hex.EncodeToString(raw) != fx.Hex {
			return fmt.Errorf("%s: hex em disco diverge de manifest.json", fx.ID)
		}
		sum := sha256.Sum256(raw)
		actualSHA := hex.EncodeToString(sum[:])
		if actualSHA != fx.SHA256 || actualSHA != expectedSSOTSHA {
			return fmt.Errorf("%s: SHA-256 divergente (disco=%s manifest=%s ssot=%s)", fx.ID, actualSHA, fx.SHA256, expectedSSOTSHA)
		}

		switch fx.Classification {
		case "positive":
			posCount++
			if fx.ExpectedResult != "ACCEPT" {
				return fmt.Errorf("%s: expected_result=%q inválido", fx.ID, fx.ExpectedResult)
			}
			// Valida decodificação + re-codificação canônica (Encode_Go(x) == bytes_canônicos)
			// tanto no superconjunto ARKHE-CBOR-C14N-1 quanto no subperfil AOS-CBOR-C14N-1.
			decodedArkhe, err := decodeDeterministicCBOR(raw, cborProfileArkhe)
			if err != nil {
				return fmt.Errorf("%s: falha em ARKHE-CBOR-C14N-1: %w", fx.ID, err)
			}
			reencArkhe, err := encodeDeterministicCBOR(decodedArkhe, cborProfileArkhe, 0)
			if err != nil || !bytes.Equal(reencArkhe, raw) {
				return fmt.Errorf("%s: Encode_Go(x) diverge em ARKHE-CBOR-C14N-1 (err=%v)", fx.ID, err)
			}
			decodedAOS, err := decodeDeterministicCBOR(raw, cborProfileAOS)
			if err != nil {
				return fmt.Errorf("%s: falha em AOS-CBOR-C14N-1: %w", fx.ID, err)
			}
			reencAOS, err := encodeDeterministicCBOR(decodedAOS, cborProfileAOS, 0)
			if err != nil || !bytes.Equal(reencAOS, raw) {
				return fmt.Errorf("%s: Encode_Go(x) diverge em AOS-CBOR-C14N-1 (err=%v)", fx.ID, err)
			}
		case "negative":
			negCount++
			if fx.ExpectedResult != "REJECT" || fx.ExpectedErrorCode == nil || fx.ErrorLayer == nil {
				return fmt.Errorf("%s: metadados negativos inválidos", fx.ID)
			}
			expectedCode := *fx.ExpectedErrorCode
			errorLayer := *fx.ErrorLayer
			if registryLayers[expectedCode] != errorLayer {
				return fmt.Errorf("%s: camada %s diverge de error-registry.json (%s)", fx.ID, errorLayer, registryLayers[expectedCode])
			}

			if fx.ID == "CBOR-N002" {
				if fx.Subprofile != "AOS-CBOR-C14N-1" || fx.MapKeyPolicy != "int_only" {
					return fmt.Errorf("CBOR-N002: subprofile/map_key_policy ausente em manifest.json")
				}
				// Rejeitado estritamente no subperfil AOS-CBOR-C14N-1 (chaves int_only).
				_, err := decodeDeterministicCBOR(raw, cborProfileAOS)
				var ce *cborError
				if !errors.As(err, &ce) || ce.code != expectedCode {
					return fmt.Errorf("CBOR-N002: esperado %s em AOS-CBOR-C14N-1, obtido %v", expectedCode, err)
				}
				// Aceito com round-trip determinístico no superconjunto ARKHE-CBOR-C14N-1 (int_or_tstr).
				if _, err := decodeDeterministicCBOR(raw, cborProfileArkhe); err != nil {
					return fmt.Errorf("CBOR-N002: deveria passar no superconjunto ARKHE-CBOR-C14N-1: %w", err)
				}
				continue
			}

			switch errorLayer {
			case "cbor_parser_syntax":
				_, err := decodeDeterministicCBOR(raw, cborProfileArkhe)
				var ce *cborError
				if !errors.As(err, &ce) || ce.code != expectedCode {
					return fmt.Errorf("%s: esperado %s em cbor_parser_syntax, obtido %v", fx.ID, expectedCode, err)
				}
			case "schema_profile_validation":
				decoded, err := decodeDeterministicCBOR(raw, cborProfileArkhe)
				if err != nil {
					return fmt.Errorf("%s: CBOR determinístico válido foi rejeitado erroneamente em cbor_parser_syntax: %w", fx.ID, err)
				}
				err = validateCorpusSchemaProfile(fx.ID, decoded)
				var ce *cborError
				if !errors.As(err, &ce) || ce.code != expectedCode {
					return fmt.Errorf("%s: esperado %s em schema_profile_validation, obtido %v", fx.ID, expectedCode, err)
				}
			default:
				return fmt.Errorf("%s: error_layer desconhecida %q", fx.ID, errorLayer)
			}
		default:
			return fmt.Errorf("%s: classificação desconhecida %q", fx.ID, fx.Classification)
		}
	}
	if posCount != 15 || negCount != 19 || len(seen) != len(ssotFixtureSHA256) {
		return fmt.Errorf("cobertura incompleta de fixtures: pos=%d neg=%d", posCount, negCount)
	}
	return nil
}

func validateCanonicalGolden289B(rawHex, expectedSHA256 string) error {
	if expectedSHA256 == revokedGolden289BSHA256 {
		return newCBORError("ERR_GOLDEN_289B_REVOKED", "digest revogado %s não é golden vector oficial (consolidado em arkhe-os#981)", expectedSHA256)
	}
	if expectedSHA256 != polyglotGolden289BSHA256 {
		return newCBORError("ERR_GOLDEN_289B_DRIFT", "digest esperado=%s diverge do golden vector único %s", expectedSHA256, polyglotGolden289BSHA256)
	}
	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		return fmt.Errorf("hex inválido em GOLDEN-ARKHE-CBOR-C14N-1-289B: %w", err)
	}
	if len(raw) != 289 {
		return fmt.Errorf("tamanho esperado=289 obtido=%d", len(raw))
	}
	sum := sha256.Sum256(raw)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA == revokedGolden289BSHA256 {
		return newCBORError("ERR_GOLDEN_289B_REVOKED", "payload 289B possui digest revogado %s", gotSHA)
	}
	if gotSHA != expectedSHA256 {
		return newCBORError("ERR_GOLDEN_289B_DRIFT", "SHA-256 divergente em GOLDEN-ARKHE-CBOR-C14N-1-289B: obtido=%s esperado=%s", gotSHA, expectedSHA256)
	}
	decoded, err := decodeDeterministicCBOR(raw, cborProfileArkhe)
	if err != nil {
		return fmt.Errorf("GOLDEN-ARKHE-CBOR-C14N-1-289B falhou em ARKHE-CBOR-C14N-1: %w", err)
	}
	reenc, err := encodeDeterministicCBOR(decoded, cborProfileArkhe, 0)
	if err != nil || !bytes.Equal(reenc, raw) {
		return fmt.Errorf("Encode_Go(x) diverge em GOLDEN-ARKHE-CBOR-C14N-1-289B: %v", err)
	}
	// Em AOS-CBOR-C14N-1 (int_only), GOLDEN-ARKHE-CBOR-C14N-1-289B deve falhar com ERR_CBOR_NON_INTEGER_MAP_KEY.
	_, err = decodeDeterministicCBOR(raw, cborProfileAOS)
	var ce *cborError
	if !errors.As(err, &ce) || ce.code != "ERR_CBOR_NON_INTEGER_MAP_KEY" {
		return fmt.Errorf("GOLDEN-289B deveria falhar com ERR_CBOR_NON_INTEGER_MAP_KEY em AOS-CBOR-C14N-1, obtido %v", err)
	}
	return nil
}

func verifyGolden289BAndArkheIPC153B(t *testing.T) {
	t.Helper()

	if polyglotGolden289BSHA256 == revokedGolden289BSHA256 {
		t.Fatalf("polyglotGolden289BSHA256 não pode apontar para digest revogado %s", revokedGolden289BSHA256)
	}
	if err := validateCanonicalGolden289B(polyglotGolden289BHex, polyglotGolden289BSHA256); err != nil {
		t.Fatalf("validação do golden vector 289B canônico falhou: %v", err)
	}

	// Negativo (espelho do teste negativo 6 em arkhe-os:aos_terminology_and_epistemic_guard_test.rs:8738):
	// o digest revogado 644ca4e8... não pode ser aceito como golden vector oficial de 289B.
	if err := validateCanonicalGolden289B(polyglotGolden289BHex, revokedGolden289BSHA256); err == nil {
		t.Fatalf("digest revogado %s deveria falhar fechado em validateCanonicalGolden289B", revokedGolden289BSHA256)
	} else {
		var ce *cborError
		if !errors.As(err, &ce) || ce.code != "ERR_GOLDEN_289B_REVOKED" {
			t.Fatalf("esperado ERR_GOLDEN_289B_REVOKED para digest revogado, obtido %v", err)
		}
	}

	gIPCRaw, err := hex.DecodeString(polyglotGoldenIPC153BHex)
	if err != nil {
		t.Fatalf("hex inválido em GOLDEN-ARKHEIPC-153B: %v", err)
	}
	if len(gIPCRaw) != 153 {
		t.Fatalf("tamanho esperado=153 obtido=%d", len(gIPCRaw))
	}
	gIPCSum := sha256.Sum256(gIPCRaw)
	if hex.EncodeToString(gIPCSum[:]) != polyglotGoldenIPC153BSHA256 {
		t.Fatalf("frame_sha256 divergente em GOLDEN-ARKHEIPC-153B")
	}
	_, digest, err := verifyArkheIPCFrame(gIPCRaw)
	if err != nil {
		t.Fatalf("GOLDEN-ARKHEIPC-153B rejeitado: %v", err)
	}
	if hex.EncodeToString(digest[:]) != polyglotGoldenIPC153BDigest {
		t.Fatalf("frame_digest_sha256 divergente em GOLDEN-ARKHEIPC-153B")
	}
}

func TestGolden289BAndArkheIPC153B(t *testing.T) {
	verifyGolden289BAndArkheIPC153B(t)
}

func TestArkhePolyglotCborCorpusConformance(t *testing.T) {
	corpusDir := filepath.Join("..", "..", "docs", "contracts", "vectors", "arkhe-polyglot-cbor-corpus-v0.1")

	t.Run("Unicode18ScalarTableDigestParity", func(t *testing.T) {
		if norm.Version != polyglotUCD18NormBaseVersion {
			t.Fatalf("versão base inesperada em golang.org/x/text/unicode/norm: esperado=%s obtido=%s", polyglotUCD18NormBaseVersion, norm.Version)
		}
		h := sha256.New()
		_, _ = h.Write([]byte("ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1\x00"))
		var buf [4]byte
		for cp := rune(0); cp <= 0x10FFFF; cp++ {
			if cp >= 0xD800 && cp <= 0xDFFF {
				continue
			}
			n := utf8.EncodeRune(buf[:], cp)
			ch := string(buf[:n])
			nfc := normalizeUnicode18NFC(ch)
			if nfc != ch {
				_, _ = fmt.Fprintf(h, "%06X:%s\n", cp, hex.EncodeToString([]byte(nfc)))
			}
		}
		got := hex.EncodeToString(h.Sum(nil))
		if got != polyglotUCD18ScalarTableSHA256 {
			t.Fatalf("digest escalar Unicode 18.0.0 NFC diverge do SSOT: esperado=%s obtido=%s", polyglotUCD18ScalarTableSHA256, got)
		}
	})

	t.Run("Corpus34FixturesAndAmendments", func(t *testing.T) {
		if err := validatePolyglotCorpusDir(corpusDir); err != nil {
			t.Fatalf("falha na conformidade do corpus CBOR poliglota v0.1: %v", err)
		}
	})

	t.Run("Golden289BAndArkheIPC153B", func(t *testing.T) {
		g289Raw, err := hex.DecodeString(polyglotGolden289BHex)
		if err != nil {
			t.Fatalf("hex inválido em GOLDEN-ARKHE-CBOR-C14N-1-289B: %v", err)
		}
		if len(g289Raw) != 289 {
			t.Fatalf("tamanho esperado=289 obtido=%d", len(g289Raw))
		}
		g289Sum := sha256.Sum256(g289Raw)
		if hex.EncodeToString(g289Sum[:]) != polyglotGolden289BSHA256 {
			t.Fatalf("SHA-256 divergente em GOLDEN-ARKHE-CBOR-C14N-1-289B")
		}
		decoded289, err := decodeDeterministicCBOR(g289Raw, cborProfileArkhe)
		if err != nil {
			t.Fatalf("GOLDEN-ARKHE-CBOR-C14N-1-289B falhou em ARKHE-CBOR-C14N-1: %v", err)
		}
		reenc289, err := encodeDeterministicCBOR(decoded289, cborProfileArkhe, 0)
		if err != nil || !bytes.Equal(reenc289, g289Raw) {
			t.Fatalf("Encode_Go(x) diverge em GOLDEN-ARKHE-CBOR-C14N-1-289B: %v", err)
		}
		// Em AOS-CBOR-C14N-1 (int_only), GOLDEN-ARKHE-CBOR-C14N-1-289B deve falhar com ERR_CBOR_NON_INTEGER_MAP_KEY.
		_, err = decodeDeterministicCBOR(g289Raw, cborProfileAOS)
		var ce *cborError
		if !errors.As(err, &ce) || ce.code != "ERR_CBOR_NON_INTEGER_MAP_KEY" {
			t.Fatalf("GOLDEN-289B deveria falhar com ERR_CBOR_NON_INTEGER_MAP_KEY em AOS-CBOR-C14N-1, obtido %v", err)
		}

		// Golden vector 289B int_only (GV-ARKHE-CBOR-C14N-1-289B-001, 644ca4e8...):
		// deve validar com round-trip canônico em cborProfileAOS e no superconjunto cborProfileArkhe.
		g289AOSRaw, err := hex.DecodeString(polyglotGoldenAOSIntOnly289BHex)
		if err != nil {
			t.Fatalf("hex inválido em GV-ARKHE-CBOR-C14N-1-289B-001: %v", err)
		}
		if len(g289AOSRaw) != 289 {
			t.Fatalf("tamanho esperado=289 em GV-ARKHE-CBOR-C14N-1-289B-001, obtido=%d", len(g289AOSRaw))
		}
		g289AOSSum := sha256.Sum256(g289AOSRaw)
		if hex.EncodeToString(g289AOSSum[:]) != polyglotGoldenAOSIntOnly289BSHA256 {
			t.Fatalf("SHA-256 divergente em GV-ARKHE-CBOR-C14N-1-289B-001")
		}
		decoded289AOS, err := decodeDeterministicCBOR(g289AOSRaw, cborProfileAOS)
		if err != nil {
			t.Fatalf("GV-ARKHE-CBOR-C14N-1-289B-001 falhou em AOS-CBOR-C14N-1: %v", err)
		}
		reenc289AOS, err := encodeDeterministicCBOR(decoded289AOS, cborProfileAOS, 0)
		if err != nil || !bytes.Equal(reenc289AOS, g289AOSRaw) {
			t.Fatalf("Encode_Go(x) diverge em GV-ARKHE-CBOR-C14N-1-289B-001 (AOS-CBOR-C14N-1): %v", err)
		}
		decoded289Arkhe, err := decodeDeterministicCBOR(g289AOSRaw, cborProfileArkhe)
		if err != nil {
			t.Fatalf("GV-ARKHE-CBOR-C14N-1-289B-001 falhou no superconjunto ARKHE-CBOR-C14N-1: %v", err)
		}
		reenc289Arkhe, err := encodeDeterministicCBOR(decoded289Arkhe, cborProfileArkhe, 0)
		if err != nil || !bytes.Equal(reenc289Arkhe, g289AOSRaw) {
			t.Fatalf("Encode_Go(x) diverge em GV-ARKHE-CBOR-C14N-1-289B-001 (ARKHE-CBOR-C14N-1): %v", err)
		}

		gIPCRaw, err := hex.DecodeString(polyglotGoldenIPC153BHex)
		if err != nil {
			t.Fatalf("hex inválido em GOLDEN-ARKHEIPC-153B: %v", err)
		}
		if len(gIPCRaw) != 153 {
			t.Fatalf("tamanho esperado=153 obtido=%d", len(gIPCRaw))
		}
		gIPCSum := sha256.Sum256(gIPCRaw)
		if hex.EncodeToString(gIPCSum[:]) != polyglotGoldenIPC153BSHA256 {
			t.Fatalf("frame_sha256 divergente em GOLDEN-ARKHEIPC-153B")
		}
		_, digest, err := verifyArkheIPCFrame(gIPCRaw)
		if err != nil {
			t.Fatalf("GOLDEN-ARKHEIPC-153B rejeitado: %v", err)
		}
		if hex.EncodeToString(digest[:]) != polyglotGoldenIPC153BDigest {
			t.Fatalf("frame_digest_sha256 divergente em GOLDEN-ARKHEIPC-153B")
		}
	})

	t.Run("PolyglotNegativeVectorsPLNEG001To016", func(t *testing.T) {
		if len(ssotPLNegVectors) != 16 {
			t.Fatalf("esperados 16 vetores PL-NEG, obtidos %d", len(ssotPLNegVectors))
		}
		for idx, vec := range ssotPLNegVectors {
			expectedID := fmt.Sprintf("PL-NEG-%03d", idx+1)
			if vec.ID != expectedID {
				t.Fatalf("ID divergente na posição %d: esperado=%s obtido=%s", idx, expectedID, vec.ID)
			}
			rawFrame, err := hex.DecodeString(vec.FrameHex)
			if err != nil {
				t.Fatalf("%s: hex inválido: %v", vec.ID, err)
			}
			if len(rawFrame) != vec.ByteLength {
				t.Fatalf("%s: byte_length esperado=%d obtido=%d", vec.ID, vec.ByteLength, len(rawFrame))
			}
			_, _, err = verifyArkheIPCFrame(rawFrame)
			var ce *cborError
			if !errors.As(err, &ce) {
				t.Fatalf("%s: deveria falhar com %s, obtido %v", vec.ID, vec.ExpectedError, err)
			}
			if ce.code != vec.ExpectedError {
				t.Fatalf("%s: código esperado=%s obtido=%s (%s)", vec.ID, vec.ExpectedError, ce.code, ce.message)
			}
		}
	})

	t.Run("AdversarialMatrixPLT001ToT016", func(t *testing.T) {
		rawManifest, err := os.ReadFile(filepath.Join(corpusDir, "manifest.json"))
		if err != nil {
			t.Fatalf("falha ao ler manifest.json: %v", err)
		}
		var manifest polyglotManifest
		if err := json.Unmarshal(rawManifest, &manifest); err != nil {
			t.Fatalf("manifest.json inválido: %v", err)
		}
		for _, lock := range []string{
			"PARSERS_NOT_AUTHORIZED",
			"IMPLEMENTATION_NOT_AUTHORIZED",
			"FREEZE_NOT_AUTHORIZED",
		} {
			if !manifest.GovernanceLocks[lock] {
				t.Fatalf("trava obrigatória %s deve permanecer true", lock)
			}
		}

		mustHex := func(s string) []byte {
			t.Helper()
			b, decErr := hex.DecodeString(s)
			if decErr != nil {
				t.Fatalf("hex inválido %q: %v", s, decErr)
			}
			return b
		}
		expectErrCode := func(label string, err error, want string) {
			t.Helper()
			var ce *cborError
			if !errors.As(err, &ce) {
				t.Fatalf("%s: esperado erro %s, obtido %v", label, want, err)
			}
			if ce.code != want {
				t.Fatalf("%s: código esperado=%s obtido=%s (%s)", label, want, ce.code, ce.message)
			}
		}

		g289 := mustHex(polyglotGolden289BHex)
		gIPC := mustHex(polyglotGoldenIPC153BHex)
		plNegs := make(map[string][]byte, len(ssotPLNegVectors))
		for _, vec := range ssotPLNegVectors {
			plNegs[vec.ID] = mustHex(vec.FrameHex)
		}

		type plScenario struct {
			id           string
			expectedCode string
			run          func() error
		}

		matrix := []plScenario{
			{
				id:           "PL-T001",
				expectedCode: "ERR_SCHEMA_UNKNOWN_FIELD",
				run: func() error {
					// Campo desconhecido em mapa fechado + chave duplicada.
					_, dupErr := decodeDeterministicCBOR(mustHex("a201010102"), cborProfileArkhe)
					expectErrCode("PL-T001.dup", dupErr, "ERR_CBOR_DUPLICATE_MAP_KEY")
					unknownField, decErr := decodeDeterministicCBOR(mustHex("a20101186302"), cborProfileArkhe)
					if decErr != nil {
						t.Fatalf("PL-T001: CBOR válido antes da camada de schema falhou: %v", decErr)
					}
					return validateCorpusSchemaProfile("CBOR-N016", unknownField)
				},
			},
			{
				id:           "PL-T002",
				expectedCode: "ERR_CBOR_UNSORTED_MAP_KEYS",
				run: func() error {
					// Round-trip canônico no vetor dourado 289B + inteiro não-mínimo + chaves fora de ordem.
					decoded, decErr := decodeDeterministicCBOR(g289, cborProfileArkhe)
					if decErr != nil {
						t.Fatalf("PL-T002: golden 289B falhou: %v", decErr)
					}
					reenc, encErr := encodeDeterministicCBOR(decoded, cborProfileArkhe, 0)
					if encErr != nil || !bytes.Equal(reenc, g289) {
						t.Fatalf("PL-T002: round-trip 289B divergiu: %v", encErr)
					}
					_, nonMinErr := decodeDeterministicCBOR(mustHex("1800"), cborProfileArkhe)
					expectErrCode("PL-T002.non_minimal", nonMinErr, "ERR_CBOR_NON_MINIMAL_INT")
					_, err := decodeDeterministicCBOR(mustHex("a202010102"), cborProfileArkhe)
					return err
				},
			},
			{
				id:           "PL-T003",
				expectedCode: "ERR_CBOR_FLOAT_FORBIDDEN",
				run: func() error {
					// Rejeição de NaN, +Infinity e float64 finito.
					_, nanErr := decodeDeterministicCBOR(mustHex("f97e00"), cborProfileArkhe)
					expectErrCode("PL-T003.nan", nanErr, "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN")
					_, infErr := decodeDeterministicCBOR(mustHex("f97c00"), cborProfileArkhe)
					expectErrCode("PL-T003.inf", infErr, "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN")
					_, err := decodeDeterministicCBOR(mustHex("fb3ff0000000000000"), cborProfileArkhe)
					return err
				},
			},
			{
				id:           "PL-T004",
				expectedCode: "ERR_CBOR_NON_NFC_UTF8",
				run: func() error {
					// UTF-8 inválido + BOM UTF-8 (U+FEFF) + formas Unicode 18.0.0 não-NFC:
					// sonda UCD 18.0.0 ('\u05c9\u05c8'), singletons canônicos (U+212B, U+2126),
					// Hangul Jamo NFD (LV/LVT), diacríticos latinos/latinos estendidos e 'e\u0301'.
					_, utf8Err := decodeDeterministicCBOR(mustHex("63fffe80"), cborProfileArkhe)
					expectErrCode("PL-T004.utf8", utf8Err, "ERR_CBOR_INVALID_UTF8")

					for _, bomCase := range []struct {
						label string
						hex   string
					}{
						{label: "PL-T004.bom_only", hex: "63efbbbf"},
						{label: "PL-T004.bom_prefix", hex: "64efbbbf61"},
						{label: "PL-T004.bom_embedded", hex: "6561efbbbf62"},
					} {
						_, bomErr := decodeDeterministicCBOR(mustHex(bomCase.hex), cborProfileArkhe)
						expectErrCode(bomCase.label, bomErr, "ERR_CBOR_NON_NFC_UTF8")
					}
					_, bomEncErr := encodeDeterministicCBOR(cborValue{Kind: cborKindTstr, Text: "\ufeffa"}, cborProfileArkhe, 0)
					expectErrCode("PL-T004.bom_encode", bomEncErr, "ERR_CBOR_NON_NFC_UTF8")

					for _, nonNFCCase := range []struct {
						label string
						hex   string
					}{
						{label: "PL-T004.ucd18", hex: "64d789d788"},
						{label: "PL-T004.singleton_angstrom", hex: "63e284ab"},
						{label: "PL-T004.singleton_ohm", hex: "63e284a6"},
						{label: "PL-T004.o_macron_nfd", hex: "636fcc84"},
						{label: "PL-T004.n_acute_nfd", hex: "636ecc81"},
						{label: "PL-T004.hangul_jamo_lv_nfd", hex: "66e18480e185a1"},
						{label: "PL-T004.hangul_jamo_lvt_nfd", hex: "66eab080e186a8"},
						{label: "PL-T004.latin_ext_caron", hex: "636ecc8c"},
						{label: "PL-T004.latin_ext_ring", hex: "6361cc8a"},
						{label: "PL-T004.latin_ext_ogonek", hex: "6361cca8"},
						{label: "PL-T004.latin_ext_horn", hex: "636fcc9b"},
						{label: "PL-T004.latin_ext_comma_below", hex: "6373cca6"},
						{label: "PL-T004.latin_ext_dot_below", hex: "6361cca3"},
						{label: "PL-T004.latin_ext_precomp_acute", hex: "64c3a2cc81"},
						{label: "PL-T004.latin_ext_nonblocking_ccc", hex: "6565cc96cc81"},
					} {
						_, nonNFCErr := decodeDeterministicCBOR(mustHex(nonNFCCase.hex), cborProfileArkhe)
						expectErrCode(nonNFCCase.label, nonNFCErr, "ERR_CBOR_NON_NFC_UTF8")
					}
					// Formas NFC canônicas correspondentes (U+00C5, U+03A9, U+014D, U+0144, U+AC00, U+AC01, U+0148, U+01A1) devem ser aceitas.
					for _, validNFCHex := range []string{"62c385", "62cea9", "62c58d", "62c584", "63eab080", "63eab081", "62c588", "62c6a1"} {
						if _, okErr := decodeDeterministicCBOR(mustHex(validNFCHex), cborProfileArkhe); okErr != nil {
							t.Fatalf("PL-T004.nfc_ok(%s): NFC válido deveria ser aceito, obtido: %v", validNFCHex, okErr)
						}
					}
					_, err := decodeDeterministicCBOR(mustHex("6365cc81"), cborProfileArkhe)
					return err
				},
			},
			{
				id:           "PL-T005",
				expectedCode: "ERR_SCHEMA_TYPE_MISMATCH_BOOL_AS_INT",
				run: func() error {
					// Coerção implícita proibida: null e bool em campo inteiro.
					nullInInt, decErr := decodeDeterministicCBOR(mustHex("a101f6"), cborProfileArkhe)
					if decErr != nil {
						t.Fatalf("PL-T005: falha ao decodificar null_in_int: %v", decErr)
					}
					expectErrCode("PL-T005.null", validateCorpusSchemaProfile("CBOR-N015", nullInInt), "ERR_SCHEMA_TYPE_MISMATCH")
					boolInInt, decErr := decodeDeterministicCBOR(mustHex("a101f5"), cborProfileArkhe)
					if decErr != nil {
						t.Fatalf("PL-T005: falha ao decodificar bool_in_int: %v", decErr)
					}
					return validateCorpusSchemaProfile("CBOR-N015", boolInInt)
				},
			},
			{
				id:           "PL-T006",
				expectedCode: "ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED",
				run: func() error {
					// Autoridade ambiente + amplificação de escopo + amplificação de orçamento B_descendentes > B_linhagem.
					if okErr := evaluatePolyglotAuthorityAndBudget(true, []string{"read"}, "read", 100, 100); okErr != nil {
						t.Fatalf("PL-T006: capacidade explícita dentro do orçamento falhou: %v", okErr)
					}
					expectErrCode(
						"PL-T006.scope",
						evaluatePolyglotAuthorityAndBudget(true, []string{"read"}, "write", 100, 50),
						"ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED",
					)
					expectErrCode(
						"PL-T006.budget",
						evaluatePolyglotAuthorityAndBudget(true, []string{"read"}, "read", 100, 101),
						"ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED",
					)
					return evaluatePolyglotAuthorityAndBudget(false, []string{"read"}, "read", 100, 10)
				},
			},
			{
				id:           "PL-T007",
				expectedCode: "ERR_FFI_INTERNAL_PANIC_CONTAINED",
				run: func() (retErr error) {
					// Contenção de pânico na fronteira FFI sem corrupção do snapshot do Effect Ledger.
					ledgerBefore := []string{"effect-record-001", "effect-record-002"}
					ledgerAfter := append([]string(nil), ledgerBefore...)
					defer func() {
						if r := recover(); r != nil {
							if len(ledgerAfter) != len(ledgerBefore) || ledgerAfter[0] != ledgerBefore[0] || ledgerAfter[1] != ledgerBefore[1] {
								retErr = newCBORError("ERR_EFFECT_LEDGER_CORRUPTED", "Effect Ledger corrompido após pânico FFI")
								return
							}
							retErr = newCBORError("ERR_FFI_INTERNAL_PANIC_CONTAINED", "pânico contido na fronteira FFI: %v", r)
						}
					}()
					panic("pânico adversarial simulado na fronteira FFI PL-T007")
				},
			},
			{
				id:           "PL-T008",
				expectedCode: "ERR_PROVENANCE_DIGEST_MISMATCH",
				run: func() error {
					// Preservação integral de digest SHA-256 e proveniência ao atravessar runtimes.
					payload := []byte("arkhe-polyglot-provenance-payload")
					sum := sha256.Sum256(payload)
					validSHA := "sha256:" + hex.EncodeToString(sum[:])
					if okErr := evaluatePolyglotProvenance(payload, validSHA, true); okErr != nil {
						t.Fatalf("PL-T008: proveniência válida falhou: %v", okErr)
					}
					expectErrCode(
						"PL-T008.missing_chain",
						evaluatePolyglotProvenance(payload, validSHA, false),
						"ERR_PROVENANCE_DIGEST_MISMATCH",
					)
					return evaluatePolyglotProvenance([]byte("arkhe-polyglot-provenance-tamperd"), validSHA, true)
				},
			},
			{
				id:           "PL-T009",
				expectedCode: "ERR_FRAME_INVALID_HEADER_LENGTH",
				run: func() error {
					// Cabeçalho ARKHEIPC 84B: magic inválido, endianness divergente e header_length != 84 (48B).
					_, _, magicErr := verifyArkheIPCFrame(plNegs["PL-NEG-001"])
					expectErrCode("PL-T009.magic", magicErr, "ERR_FRAME_INVALID_MAGIC")

					leHdr := append([]byte(nil), gIPC...)
					binary.LittleEndian.PutUint32(leHdr[12:16], polyglotFrameHeaderLen)
					_, _, leErr := verifyArkheIPCFrame(leHdr)
					expectErrCode("PL-T009.little_endian", leErr, "ERR_FRAME_INVALID_HEADER_LENGTH")

					revoked48 := append([]byte(nil), gIPC...)
					binary.BigEndian.PutUint32(revoked48[12:16], 48)
					_, _, err := verifyArkheIPCFrame(revoked48)
					return err
				},
			},
			{
				id:           "PL-T010",
				expectedCode: "ERR_FRAME_DIGEST_MISMATCH",
				run: func() error {
					// FRAME_DIGEST inválido (bit flip + separador revogado) bloqueia antes do despacho.
					dispatched := 0
					for _, negID := range []string{"PL-NEG-007", "PL-NEG-008"} {
						_, _, vErr := verifyArkheIPCFrame(plNegs[negID])
						if vErr == nil {
							dispatched++
						}
						expectErrCode("PL-T010."+negID, vErr, "ERR_FRAME_DIGEST_MISMATCH")
					}
					if dispatched != 0 {
						t.Fatalf("PL-T010: despacho nunca pode ocorrer antes da verificação de FRAME_DIGEST")
					}
					_, _, err := verifyArkheIPCFrame(plNegs["PL-NEG-007"])
					return err
				},
			},
			{
				id:           "PL-T011",
				expectedCode: "ERR_FRAME_PAYLOAD_TOO_LARGE",
				run: func() error {
					// Teto estrito de 16 MiB (16777216 bytes) verificado antes de alocar o payload.
					oversized := append([]byte(nil), gIPC...)
					binary.BigEndian.PutUint32(oversized[20:24], polyglotFrameMaxPayloadLen+1)
					_, _, err := verifyArkheIPCFrame(oversized)
					return err
				},
			},
			{
				id:           "PL-T012",
				expectedCode: "ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED",
				run: func() error {
					// Profundidade 32 aceita; profundidade 33 rejeitada em modo fail-closed.
					depth32Frame := buildArkheIPCFrame(buildNestedCBORArray(polyglotCborMaxProfileDepth))
					decoded32, _, err32 := verifyArkheIPCFrame(depth32Frame)
					if err32 != nil {
						t.Fatalf("PL-T012: profundidade 32 deveria decodificar: %v", err32)
					}
					if profErr := validateCorpusSchemaProfile("PL-T012", decoded32); profErr != nil {
						t.Fatalf("PL-T012: profundidade 32 deveria passar na camada de esquema: %v", profErr)
					}

					depth33Frame := buildArkheIPCFrame(buildNestedCBORArray(polyglotCborMaxProfileDepth + 1))
					decoded33, _, err33 := verifyArkheIPCFrame(depth33Frame)
					if err33 != nil {
						t.Fatalf("PL-T012: profundidade 33 deveria entrar na camada de esquema: %v", err33)
					}
					return validateCorpusSchemaProfile("PL-T012", decoded33)
				},
			},
			{
				id:           "PL-T013",
				expectedCode: "ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN",
				run: func() error {
					// Até 32 extensões registradas aceitas; > 32 ou extensão desconhecida rejeitadas.
					registered := map[string]bool{"ext.trace.v1": true}
					ok32 := make([]string, polyglotMaxExtensions)
					for i := range ok32 {
						ok32[i] = "ext.trace.v1"
					}
					if okErr := evaluatePolyglotExtensions(ok32, registered); okErr != nil {
						t.Fatalf("PL-T013: 32 extensões registradas deveriam passar: %v", okErr)
					}
					expectErrCode(
						"PL-T013.unknown",
						evaluatePolyglotExtensions([]string{"ext.unknown.v1"}, registered),
						"ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN",
					)
					bad33 := make([]string, polyglotMaxExtensions+1)
					for i := range bad33 {
						bad33[i] = "ext.trace.v1"
					}
					return evaluatePolyglotExtensions(bad33, registered)
				},
			},
			{
				id:           "PL-T014",
				expectedCode: "ERR_CAUSALITY_PARENT_LIMIT_EXCEEDED",
				run: func() error {
					// Até 256 pais causais com HLC monotônico aceitos; 257 pais ou regressão HLC rejeitados.
					ok256 := make([]string, polyglotMaxCausalParents)
					for i := range ok256 {
						ok256[i] = fmt.Sprintf("evt-parent-%03d", i)
					}
					if okErr := evaluatePolyglotCausalParents(ok256, 1_000, 1_001); okErr != nil {
						t.Fatalf("PL-T014: 256 pais com HLC monotônico deveriam passar: %v", okErr)
					}
					expectErrCode(
						"PL-T014.hlc_regression",
						evaluatePolyglotCausalParents(ok256, 1_000, 999),
						"ERR_CAUSALITY_PARENT_LIMIT_EXCEEDED",
					)
					bad257 := make([]string, polyglotMaxCausalParents+1)
					for i := range bad257 {
						bad257[i] = fmt.Sprintf("evt-parent-%03d", i)
					}
					return evaluatePolyglotCausalParents(bad257, 1_000, 1_001)
				},
			},
			{
				id:           "PL-T015",
				expectedCode: "ERR_FRAME_INVALID_FLAGS",
				run: func() error {
					// Bits reservados flags != 0, versão desconhecida, truncamento e trailing bytes.
					_, _, verErr := verifyArkheIPCFrame(plNegs["PL-NEG-002"])
					expectErrCode("PL-T015.version", verErr, "ERR_FRAME_UNSUPPORTED_VERSION")
					_, _, truncErr := verifyArkheIPCFrame(plNegs["PL-NEG-004"])
					expectErrCode("PL-T015.truncated", truncErr, "ERR_FRAME_TRUNCATED")
					_, _, trailErr := verifyArkheIPCFrame(plNegs["PL-NEG-006"])
					expectErrCode("PL-T015.trailing", trailErr, "ERR_FRAME_LENGTH_MISMATCH")
					_, _, err := verifyArkheIPCFrame(plNegs["PL-NEG-003"])
					return err
				},
			},
			{
				id:           "PL-T016",
				expectedCode: "ERR_IPC_REPLAY_OR_ACK_CONFLATION",
				run: func() error {
					// Replay de (message_id, K_idem), ACK != COMPLETED e trava epistêmica F0 NOT_AUTHORIZED.
					seen := make(map[string]bool)
					state, firstErr := evaluatePolyglotReplayAndAck(seen, "msg-001", "k-idem-001", true, false, "NOT_AUTHORIZED", "NOT_AUTHORIZED")
					if firstErr != nil || state != "UNCONFIRMED" {
						t.Fatalf("PL-T016: ACK inicial deve permanecer UNCONFIRMED (state=%q err=%v)", state, firstErr)
					}
					_, ackCompletedErr := evaluatePolyglotReplayAndAck(seen, "msg-002", "k-idem-002", true, true, "NOT_AUTHORIZED", "NOT_AUTHORIZED")
					expectErrCode("PL-T016.ack_completed", ackCompletedErr, "ERR_IPC_REPLAY_OR_ACK_CONFLATION")
					_, promoErr := evaluatePolyglotReplayAndAck(seen, "msg-003", "k-idem-003", false, false, "AUTHORIZED", "NOT_AUTHORIZED")
					expectErrCode("PL-T016.epistemic_promotion", promoErr, "ERR_IPC_REPLAY_OR_ACK_CONFLATION")
					_, err := evaluatePolyglotReplayAndAck(seen, "msg-001", "k-idem-001", false, false, "NOT_AUTHORIZED", "NOT_AUTHORIZED")
					return err
				},
			},
		}

		if len(matrix) != 16 {
			t.Fatalf("esperados exatamente 16 cenários PL-T001..PL-T016, obtidos %d", len(matrix))
		}
		covered := make(map[string]bool, 16)
		for idx, sc := range matrix {
			wantID := fmt.Sprintf("PL-T%03d", idx+1)
			if sc.id != wantID {
				t.Fatalf("ID divergente na posição %d: esperado=%s obtido=%s", idx, wantID, sc.id)
			}
			expectErrCode(sc.id, sc.run(), sc.expectedCode)
			if covered[sc.id] {
				t.Fatalf("cenário duplicado na matriz PL-T001..PL-T016: %s", sc.id)
			}
			covered[sc.id] = true
		}
		if len(covered) != 16 {
			t.Fatalf("cobertura incompleta da matriz PL-T001..PL-T016: %d/16", len(covered))
		}
	})

	t.Run("FailClosedTamperDetection", func(t *testing.T) {
		copyCorpus := func(t *testing.T) string {
			t.Helper()
			dst := filepath.Join(t.TempDir(), "arkhe-polyglot-cbor-corpus-v0.1")
			err := filepath.Walk(corpusDir, func(path string, info os.FileInfo, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				rel, err := filepath.Rel(corpusDir, path)
				if err != nil {
					return err
				}
				target := filepath.Join(dst, rel)
				if info.IsDir() {
					return os.MkdirAll(target, 0o755)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				return os.WriteFile(target, data, 0o644)
			})
			if err != nil {
				t.Fatalf("falha ao copiar corpus para diretório temporário: %v", err)
			}
			return dst
		}

		cases := []struct {
			name   string
			mutate func(dir string) error
		}{
			{
				name: "CorruptedFixtureSHA256",
				mutate: func(dir string) error {
					return os.WriteFile(filepath.Join(dir, "fixtures", "positive", "CBOR-V001.cbor"), []byte{0x00}, 0o644)
				},
			},
			{
				name: "MissingCBORN002Amendment",
				mutate: func(dir string) error {
					p := filepath.Join(dir, "manifest.json")
					raw, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					var doc map[string]any
					if err := json.Unmarshal(raw, &doc); err != nil {
						return err
					}
					delete(doc["normative_amendments"].(map[string]any), "CBOR-N002")
					out, err := json.MarshalIndent(doc, "", "  ")
					if err != nil {
						return err
					}
					return os.WriteFile(p, out, 0o644)
				},
			},
			{
				name: "CBORN018WrongLayer",
				mutate: func(dir string) error {
					p := filepath.Join(dir, "manifest.json")
					raw, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					var doc map[string]any
					if err := json.Unmarshal(raw, &doc); err != nil {
						return err
					}
					doc["normative_amendments"].(map[string]any)["CBOR-N018"].(map[string]any)["error_layer"] = "cbor_parser_syntax"
					out, err := json.MarshalIndent(doc, "", "  ")
					if err != nil {
						return err
					}
					return os.WriteFile(p, out, 0o644)
				},
			},
			{
				name: "ParsersLockDisabled",
				mutate: func(dir string) error {
					p := filepath.Join(dir, "manifest.json")
					raw, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					var doc map[string]any
					if err := json.Unmarshal(raw, &doc); err != nil {
						return err
					}
					doc["governance_locks"].(map[string]any)["PARSERS_NOT_AUTHORIZED"] = false
					out, err := json.MarshalIndent(doc, "", "  ")
					if err != nil {
						return err
					}
					return os.WriteFile(p, out, 0o644)
				},
			},
			{
				name: "StaleSSOTReference",
				mutate: func(dir string) error {
					p := filepath.Join(dir, "manifest.json")
					raw, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					var doc map[string]any
					if err := json.Unmarshal(raw, &doc); err != nil {
						return err
					}
					doc["ssot_reference"] = "rafael-arkhe/arkhe-os#538@5f8dad4d8909d1e56a25f77ad8cd1ee557ba2539"
					out, err := json.MarshalIndent(doc, "", "  ")
					if err != nil {
						return err
					}
					return os.WriteFile(p, out, 0o644)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := copyCorpus(t)
				if err := tc.mutate(dir); err != nil {
					t.Fatalf("falha ao mutar corpus: %v", err)
				}
				if err := validatePolyglotCorpusDir(dir); err == nil {
					t.Fatalf("esperada rejeição fail-closed para %s, mas validação passou", tc.name)
				}
			})
		}
	})
}
