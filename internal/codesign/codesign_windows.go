//go:build windows

package codesign

import (
	"bytes"
	"crypto/x509"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"math/big"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	securityDirectoryIndex = 4 // IMAGE_DIRECTORY_ENTRY_SECURITY
	maxCertTableSize       = 16 << 20
	winCertTypePKCSSigned  = 0x0002
)

// Inspect returns the Authenticode signature of the PE file at path.
//
// Signed means the file has its own embedded Authenticode signature (a
// non-empty security data directory). Catalog-signed files, such as many
// Windows system binaries, have no embedded signature and are reported as
// unsigned; catalog APIs are deliberately not used. Files that are not PE
// images (for example .cmd scripts) are unsigned.
func Inspect(path string) (Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return Info{}, err
	}
	defer f.Close()

	off, size, ok := securityDirectory(f)
	if !ok {
		return Info{}, nil
	}
	info := Info{Signed: true}
	info.Valid = verifyTrust(path)
	info.Signer = signerCommonName(f, off, size)
	return info, nil
}

// securityDirectory returns the file offset and size of the embedded
// certificate table, if the file is a PE image that has one.
func securityDirectory(f *os.File) (off, size uint32, ok bool) {
	pf, err := pe.NewFile(f)
	if err != nil {
		return 0, 0, false
	}
	var dd [16]pe.DataDirectory
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dd = oh.DataDirectory
	case *pe.OptionalHeader64:
		dd = oh.DataDirectory
	default:
		return 0, 0, false
	}
	d := dd[securityDirectoryIndex]
	if d.Size == 0 {
		return 0, 0, false
	}
	// For this directory VirtualAddress is a file offset, not an RVA.
	return d.VirtualAddress, d.Size, true
}

// verifyTrust asks WinVerifyTrust to verify the embedded signature, without
// network access (no revocation checks).
func verifyTrust(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	fileInfo := &windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: p,
	}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(fileInfo), //nolint:gosec // WinVerifyTrust takes the file info as an untyped pointer
	}
	verifyErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return verifyErr == nil
}

// PKCS#7 structures (RFC 2315), only as far as needed.
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type signerInfo struct {
	Version int
	IAS     issuerAndSerial
	Rest    asn1.RawValue `asn1:"optional"` // remaining fields are ignored
}

// signerCommonName extracts the subject CN of the signing certificate from
// the embedded WIN_CERTIFICATE. Any failure yields "". Only the first signer
// is considered, and only a PKCS_SIGNED_DATA table with a well formed
// ContentInfo/SignedData is understood.
func signerCommonName(f *os.File, off, size uint32) (cn string) {
	defer func() {
		if recover() != nil {
			cn = ""
		}
	}()
	if size < 8 || size > maxCertTableSize {
		return ""
	}
	st, err := f.Stat()
	if err != nil || int64(off)+int64(size) > st.Size() {
		return ""
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(off), int64(size)), buf); err != nil {
		return ""
	}
	length := binary.LittleEndian.Uint32(buf[0:4])
	certType := binary.LittleEndian.Uint16(buf[6:8])
	if certType != winCertTypePKCSSigned || length < 8 || length > size {
		return ""
	}
	der := buf[8:length]

	var ci contentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		// Some tables are followed by padding; Unmarshal tolerates trailing
		// data, so a failure here is a real parse error.
		return ""
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return ""
	}
	if len(sd.SignerInfos) == 0 {
		return ""
	}
	ias := sd.SignerInfos[0].IAS

	rest := sd.Certificates.Bytes
	for len(rest) > 0 {
		var raw asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &raw)
		if err != nil {
			return ""
		}
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			continue
		}
		if bytes.Equal(cert.RawIssuer, ias.Issuer.FullBytes) &&
			cert.SerialNumber != nil && ias.Serial != nil &&
			cert.SerialNumber.Cmp(ias.Serial) == 0 {
			return cert.Subject.CommonName
		}
	}
	return ""
}
