package auth

import "time"

// nowFunc exists so tests can pin time without reaching into the OTP library.
var nowFunc = time.Now
