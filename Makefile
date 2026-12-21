.PHONY: deps test demo
export GOTOOLCHAIN := local
export GOWORK := off

deps:
	go mod download
	go mod verify
	cd libvirt-backend && go mod download && go mod verify

test:
	go test -mod=readonly ./...
	cd libvirt-backend && CGO_ENABLED=1 go test -mod=readonly -tags libvirt ./...

demo:
	bash examples/demo.sh
