package update

import "io"

// 2 MiB is far more than thirty release notes and far less than
// enough to hurt. The body comes from outside, so it gets a ceiling.
const maxBody = 2 << 20

func limited(r io.Reader) io.Reader { return io.LimitReader(r, maxBody) }
