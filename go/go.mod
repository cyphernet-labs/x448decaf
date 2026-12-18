module github.com/cyphernet-labs/x448decaf/go

go 1.24

require github.com/cyphernet-labs/decaf448.zig/go v0.2.0

replace github.com/cyphernet-labs/decaf448.zig/go => ../deps/decaf448/go
