package updatesign

const ReleasePublicKey = "95b21520bbe32c7b006d06e5fafc2c35f64803185d6f1a1a4494a09f25b14d6f"

func Message(tag, digest string) []byte {
	return []byte("evasion-update-v1\n" + tag + "\n" + digest)
}
