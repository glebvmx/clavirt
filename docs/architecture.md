# CLAVIRT architecture

[Русский](architecture.ru.md)

## Control and execution

The API authenticates each principal within a project. The executor records
intent before requesting an external effect. The journal tracks the desired
state and the result of each operation. Observed guest state comes from the
host adapter. The public example uses the simulated path only.

~~~mermaid
flowchart TD
    CLI[clavirtctl] --> API[Project HTTPS API]
    UI[Web portal] --> API
    TF[Terraform provider] -.-> API
    API --> E[Go executor]
    E <--> DB[(SQLite journal)]
    E --> F[Fake host · Alpha]
    E -.-> L[Native libvirt adapter]
    L --> Q[QEMU / KVM]
~~~

## VM lifecycle and interruption

In the native implementation, the owner checks the request identity,
version and data protection rules. If an external action has an unknown
outcome, reconcile the original operation against the host before continuing.
Quarantine preserves protected DATA. Deleting an OS generation does not
authorize deletion of a data disk.

~~~mermaid
flowchart TD
    A[Request and expected version] --> B{Admitted?}
    B -->|No| D[Refuse and audit]
    B -->|Yes| C[Journal intent]
    C --> E[Execute on host]
    E -->|Confirmed| G[Commit result and version]
    E -->|Uncertain| F[Fence conflicting operations]
    F --> R[Read journal and host state]
    R -->|Confirmed| G
    R -->|Unresolved| F
~~~

## Network and storage

The native backend associates each guest interface with a subnet and
applies network policy at the host boundary. OS generations and protected
volumes have separate lifetimes. Backup and recovery require an independent
check of the restored guest.

~~~mermaid
flowchart TD
    VPC[VPC] --> S[Subnet]
    S --> P[Port and security groups]
    P --> VM[VM]
    S --> N[NAT gateway]
    A[Load balancer] --> P
    VM --> OS[OS generation]
    VM --> D[Protected DATA]
    OS --> Z[Storage pool / ZFS]
    D --> Z
    Z -.-> B[Backup and restore]
~~~

The native diagrams describe source paths. Migration, network configuration,
snapshots, host failure recovery and backup are outside the demo. The release
contains no production profiles, host installer or OS.
The [Terraform example](../terraform-provider-clavirt/README.md) demonstrates
the network, load balancer and database resources using a local plan.
