package migration

import "testing"

func TestSignatureWidths(t *testing.T) {
	// FIPS 205 Table 2, signature bytes for both approved hash families.
	for _, family := range []string{"SHA2", "SHAKE"} {
		for suffix, want := range map[string]int64{
			"128s": 7856, "128f": 17088, "192s": 16224,
			"192f": 35664, "256s": 29792, "256f": 49856,
		} {
			s := Signature{From: "ES256", To: "SLH-DSA-" + family + "-" + suffix}
			if !s.Valid() || s.RawBytes() != want {
				t.Errorf("%s width %d, want %d", s.To, s.RawBytes(), want)
			}
		}
	}
	for _, to := range []string{"", "128s", "SLH-DSA-SHA2-128", "SLH-DSA-SHAKE-128s ", "SLH-DSA-OTHER-256s"} {
		s := Signature{From: "ES256", To: to}
		if s.Valid() || s.RawBytes() != 0 {
			t.Errorf("accepted unknown suite %q", to)
		}
	}
}
