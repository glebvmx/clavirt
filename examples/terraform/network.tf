resource "clavirt_vpc" "demo" {
  name      = "demo"
  cidr      = "10.50.0.0/16"
  intent_id = "demo-vpc-01"
}

resource "clavirt_subnet" "apps" {
  name      = "apps"
  vpc_id    = clavirt_vpc.demo.id
  cidr      = "10.50.1.0/24"
  intent_id = "demo-apps-01"
}

resource "clavirt_subnet" "db" {
  name      = "db"
  vpc_id    = clavirt_vpc.demo.id
  cidr      = "10.50.2.0/24"
  intent_id = "demo-db-01"
}

resource "clavirt_nat_gateway" "outbound" {
  name       = "outbound"
  vpc_id     = clavirt_vpc.demo.id
  subnet_ids = [clavirt_subnet.apps.id]
  intent_id  = "demo-nat-01"
}

resource "clavirt_security_group" "apps" {
  name      = "apps"
  vpc_id    = clavirt_vpc.demo.id
  vm_ids    = [local.app_vm]
  intent_id = "demo-apps-group-01"

  egress {
    target   = "internet"
    protocol = "tcp"
    ports    = [443]
  }

  egress {
    target   = "dns"
    protocol = "udp"
    ports    = [53]
  }

  depends_on = [clavirt_nat_gateway.outbound]
}
