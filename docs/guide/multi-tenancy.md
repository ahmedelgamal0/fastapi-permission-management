# Multi-tenancy

`tenant_id: str | None` is on every principal, grant and role; `None` is the host. Host and tenant data are isolated, and the management API only sees the calling principal's tenant.

Each permission declares `multi_tenancy_side` (`HOST`, `TENANT` or `BOTH`): a host-only permission is denied inside a tenant, cannot be granted there, and is hidden from the tenant's permission tree.

Seed each tenant with `seed(tenant_id=...)`; see [Seeding](seeding.md). A runnable example is [`examples/04_multi_tenant.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/04_multi_tenant.py).
