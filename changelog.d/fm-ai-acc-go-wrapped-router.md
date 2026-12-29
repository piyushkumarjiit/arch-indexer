type: fixed

Go routes registered on unknown or wrapped router values (including untraced group factories and embedded-group wrappers) now report `partial` confidence instead of `exact`, while `net/http` package receivers and internal zero-argument root-router factories stay `exact`. Non-router calls with slashless first arguments are ignored when the receiver is a known non-router (such as a logger package or an internal struct with no embeds) or lacks a plausible handler argument, and registered paths without a leading slash are normalized with a single leading slash.
