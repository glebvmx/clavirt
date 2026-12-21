resource "clavirt_alb" "web" {
  name            = "web"
  vpc_id          = clavirt_vpc.demo.id
  apps_subnet_id  = clavirt_subnet.apps.id
  proxy_vm_id     = local.proxy_vm
  frontend_ip     = "10.50.1.90"
  certificate_ref = "demo-web"
  intent_id       = "demo-alb-01"

  http_routes {
    hostname    = "app.example.test"
    path_prefix = "/"
    health_path = "/health"
    targets {
      vm_id = local.app_vm
      port  = 8080
    }
  }

  git_ssh {
    vm_id = local.app_vm
    port  = 22
  }
}
