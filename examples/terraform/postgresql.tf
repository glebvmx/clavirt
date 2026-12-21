resource "clavirt_managed_postgresql" "app" {
  name                  = "app-db"
  engine_version        = "17"
  vpc_id                = clavirt_vpc.demo.id
  apps_subnet_id        = clavirt_subnet.apps.id
  db_subnet_id          = clavirt_subnet.db.id
  apps_group            = local.db_clients
  database_name         = "app"
  app_role              = "app_owner"
  backup_retention_days = 7
  deletion_protection   = true
  intent_id             = "demo-pg-01"

  # Shared sizing for the primary and standby VMs.
  member {
    vcpu          = 2
    memory_mib    = 2048
    data_size_gib = 20
  }
}

resource "clavirt_managed_postgresql_user" "reports" {
  cluster_id = clavirt_managed_postgresql.app.id
  name       = "reports"
  intent_id  = "demo-reports-role-01"
}

resource "clavirt_managed_postgresql_database" "reports" {
  cluster_id     = clavirt_managed_postgresql.app.id
  name           = "reports"
  owner          = clavirt_managed_postgresql_user.reports.name
  apps_group     = local.db_clients
  apps_subnet_id = clavirt_subnet.apps.id
  intent_id      = "demo-reports-db-01"
}
