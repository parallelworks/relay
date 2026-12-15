module github.com/parallelworks/relay/bench

go 1.27.0

toolchain go1.27.5

require (
	github.com/coder/websocket v1.8.16
	github.com/parallelworks/relay v0.0.0
	go.uber.org/goleak v1.3.0
	golang.org/x/perf v0.0.0-20261209194708-331cfee220ce
)

require (
	github.com/aclements/go-moremath v0.0.0-20241023150245-c8bbc672ef66 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
)

replace github.com/parallelworks/relay => ../
