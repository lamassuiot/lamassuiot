package kmipxml

import "github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"

// Names the OASIS 2.1 test files use that the 2.1 Specification does not define. They are accepted only with
// Options.AllowSymbols, so production decoding never sees them (CT design, "Spec and corpus errata").
var (
	corpusEnumErrata = map[ttlv.Tag]map[string]uint32{
		// TC-DLOGIN-2, 5, 7, 9, 11 and 13; the Specification spells it "Not Authorised" (0x00000039).
		ttlv.TagResultReason: {"NotAuthorized": 0x00000039},
	}
	corpusMaskErrata = map[ttlv.Tag]map[string]uint32{
		// TC-PKCS12-1-21, TC-CERTATTR-1-21; a KMIP 1.x bit that 2.1 marks reserved.
		ttlv.TagCryptographicUsageMask: {"ContentCommitment": 0x00000040},
	}
)
