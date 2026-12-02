# Pricing the checkout

Prices were retrieved on November 24, 2026. The database rows in `prices.csv` come from the November 20 AWS public regional Amazon RDS catalog for US East (N. Virginia). Use USD, on-demand pricing, 730 compute hours and one month of storage. RDS provisions 30 GiB of gp3. The Aurora scenario assumes the application consumes an average of 30 billed GB across the month. Actual data layout and billed space can differ.

| Monthly database component | RDS for PostgreSQL Multi-AZ | Aurora PostgreSQL Standard |
|---|---:|---:|
| Compute | 730 × $0.45 = $328.50 | 730 × 2 × $0.26 = $379.60 |
| Storage | 30 × $0.23 = $6.90 | 30 × $0.10 = $3.00 |
| Billed I/O | Included at the configured gp3 baseline | $0.20 per million operations |
| Total before Aurora I/O | $335.40 | $382.60 |

| Hypothetical monthly Aurora I/Os | RDS | Aurora | Monthly premium |
|---:|---:|---:|---:|
| 1 million | $335.40 | $382.80 | $47.40 |
| 10 million | $335.40 | $384.60 | $49.20 |
| 100 million | $335.40 | $402.60 | $67.20 |

The RDS compute and storage rates each include the standby. Aurora bills each member for compute and the cluster once for the shared volume. The Aurora base is $47.20 higher. Solving for equal costs yields −236 million monthly I/Os, outside the feasible range in this scenario. A different instance family, storage footprint, discount or read workload needs its own calculation.

These database totals assume included backup capacity. They exclude excess backup or retained snapshots, optional observability, data transfer, application infrastructure, discounts, credits, support and tax. The test runner, public IPv4 address, temporary managed secrets and evidence bucket are experiment expenses. Cross-AZ client/database traffic can change the production bill. The synthetic client provides no defensible production I/O forecast. For an existing Aurora Standard cluster, collect the cluster-volume billed read/write operation counts across the month and compare against the bill.

Sources: [Amazon RDS for PostgreSQL pricing](https://aws.amazon.com/rds/postgresql/pricing/), [Amazon Aurora pricing](https://aws.amazon.com/rds/aurora/pricing/), [Aurora CloudWatch metrics](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.AuroraMonitoring.Metrics.html). The exact dated catalog and SKU for each price are in `prices.csv`.
