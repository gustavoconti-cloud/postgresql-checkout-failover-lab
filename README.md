# PostgreSQL checkout failover lab

Companion material for a comparison of Amazon RDS for PostgreSQL Multi-AZ and Amazon Aurora PostgreSQL during a synthetic checkout workload.

- [Reproduce the lab](lab/README.md): infrastructure template, operator commands, runner, and cleanup. Deploy only into your own authorized test account. The AWS resources are billable.
- [Compare the six measured trials](results/trials.csv): client-observed gaps and order reconciliation counts. A blank gap means the review did not produce a defensible point estimate for that trial.
- [Review the cost model](pricing/price-model.md) and its [pricing inputs](pricing/prices.csv).

The measured setup used PostgreSQL 16.15 in US East (N. Virginia). It is a lab, not an uptime or data-loss guarantee for production. The results distinguish a client acknowledgement from the later presence of the order on the writer.

Run the evidence unit tests locally from the repository root (Python 3.11+):

```powershell
python -B -m unittest discover -s lab/runner -p test_evidence.py
```
