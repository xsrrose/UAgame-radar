package service

// Called with s.mu held. Share tokens grant viewing of one room only and are
// persisted in the existing private (0600) room-state file, never in logs.
func (r *room) ensureShareToken() {
	if r.ShareDisabled || r.ShareToken != "" && hash(r.ShareToken) == r.ShareHash {
		return
	}
	// Older releases stored only the hash. Keep an already-issued link valid
	// through migration; an explicit rotation or revocation clears both hashes.
	if r.ShareHash != "" {
		r.LegacyShareHash = r.ShareHash
	}
	r.ShareToken = randomToken()
	r.ShareHash = hash(r.ShareToken)
}

func (r *room) acceptsShareHash(value string) bool {
	return !r.ShareDisabled && value != "" &&
		(value == r.ShareHash || value == r.LegacyShareHash)
}

func (s *Service) shareURL(r *room) string {
	if r.ShareDisabled || r.ShareToken == "" || hash(r.ShareToken) != r.ShareHash {
		return ""
	}
	return s.cfg.PublicURL + "/#share=" + r.ShareToken
}
