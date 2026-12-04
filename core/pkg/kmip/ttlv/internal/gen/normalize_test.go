package main

import "testing"

// Profiles 2.1 §5.4.1.1 / §5.5.1.1.
func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"Activation Date":             "ActivationDate",
		"PKCS#11 Function":            "PKCS_11Function",
		"SHA-256":                     "SHA_256",
		"3DES":                        "DES3",
		"X.509":                       "X_509",
		"Polynomial Sharing GF (2^8)": "PolynomialSharingGF2_8",
		"Not Authorised":              "NotAuthorised",
		"On-line storage":             "OnLineStorage",
		"RSA-PSS":                     "RSA_PSS",
		"P-256":                       "P_256",
		"SHA3-256":                    "SHA3_256",
		"Diffie-Hellman":              "DiffieHellman",
	}
	for in, want := range cases {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}
