.PHONY: deps test demo terraform-plan
export GOTOOLCHAIN := local
export GOWORK := off

deps:
	go mod download
	go mod verify
	cd libvirt-backend && go mod download && go mod verify
	cd terraform-provider-clavirt && go mod download && go mod verify

test:
	go test -mod=readonly ./...
	cd libvirt-backend && CGO_ENABLED=1 go test -mod=readonly -tags libvirt ./...
	cd terraform-provider-clavirt && CGO_ENABLED=0 go test -mod=readonly ./...

demo:
	bash examples/demo.sh

terraform-plan:
	bash examples/terraform/plan.sh
