# Attribute-Based Access Control (ABAC) for Row-Level Security and Column Masking

Plug-and-play Databricks demo showcasing **Attribute-Based Access Control (ABAC)** in Unity Catalog — now **GA** as of April 23, 2026.

Tag your data once, write your policy once, and let Unity Catalog enforce row-level security and column masking everywhere automatically.

## Quick Start

1. **Clone this repo** into your Databricks workspace (or import the notebook directly):
   ```bash
   git clone https://github.com/CheeYuTan/abac-row-column-security.git
   ```
2. **Open** `notebooks/abac-row-column-security-interactive-demo.py` in Databricks.
3. **Attach** to a Unity Catalog-enabled cluster or SQL warehouse (DBR 15.4+ recommended).
4. **Run all cells** — the notebook is self-contained and creates its own catalog, schema, tables, tags, and policies.

## What's Inside

- `notebooks/abac-row-column-security-interactive-demo.py` — End-to-end interactive demo:
  - Creates an FSI customer 360 dataset (transactions with SSN, account_number, balance, region)
  - Tags sensitive columns as `pii` and rows with a `region` tag
  - Defines ABAC policies that:
    - Mask PII columns for analysts
    - Filter rows by region for regional branch managers
  - Demonstrates a **single tagged policy governing multiple banking tables at once**
  - Uses session-aware functions: `current_user()`, `is_account_group_member()`, session tags
- `assets/` — Supporting screenshots and GIFs (if included)

## Key Capabilities Demonstrated

- **Tag-driven row filters and column masks** that scale across thousands of tables automatically
- **Policies defined once** in Unity Catalog and inherited based on tag assignments at catalog, schema, table, or column level
- **Session-aware policies** using `current_user()`, `is_account_group_member()`, and session tags for dynamic access decisions

## Prerequisites

- Databricks workspace with **Unity Catalog** enabled
- Permissions to create catalogs, schemas, tags, and policies (typically metastore admin or equivalent)
- DBR **15.4 LTS** or newer (or a Serverless SQL warehouse)
- Ability to create or reference account-level groups (e.g., `analysts`, `apac_branch_managers`) for the governance scenarios

## Why This Matters

Governance at scale is broken when every new table requires copy-pasting a row filter function. ABAC flips the model: tag your data once, write your policy once, and let Unity Catalog enforce it everywhere. For a bank with hundreds of customer tables across regions, this is the difference between **weeks of governance work and minutes**.

## Blog Post

📝 Full walkthrough and deeper commentary: _coming soon_

## Documentation

- [ABAC in Unity Catalog — Official Docs](https://docs.databricks.com/aws/en/data-governance/unity-catalog/abac/)

## Tags

`Databricks` · `UnityCatalog` · `DataGovernance` · `ABAC` · `FinancialServices`

## License

MIT — see [LICENSE](LICENSE).
