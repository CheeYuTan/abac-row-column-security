# Databricks notebook source
# MAGIC %md
# MAGIC # Attribute-Based Access Control (ABAC) for Row-Level Security and Column Masking — Interactive Demo
# MAGIC
# MAGIC | | |
# MAGIC |---|---|
# MAGIC | **Feature Stage** | GA |
# MAGIC | **Documentation** | [Databricks Docs](https://docs.databricks.com/aws/en/data-governance/unity-catalog/abac/) |
# MAGIC | **Domain** | Financial Services / Banking |
# MAGIC | **Runtime** | DBR 16.4+ (or Serverless) required |
# MAGIC
# MAGIC ---
# MAGIC
# MAGIC ## What You'll Learn
# MAGIC
# MAGIC 1. **Tag-driven governance** — Define a governed-tag vocabulary once, then let ABAC policies apply automatically wherever those tags appear.
# MAGIC 2. **One policy, many tables** — Attach a row-filter or column-mask policy at the schema level and watch it cascade across every table — including ones created after the policy.
# MAGIC 3. **A real FSI Customer 360 scenario** — Mask SSN / email / phone / account numbers for ordinary analysts, hide entire rows from the wrong region, and produce an audit-ready governance scorecard — all without rewriting queries.
# MAGIC
# MAGIC ## Prerequisites
# MAGIC
# MAGIC - Databricks workspace with **Unity Catalog** enabled
# MAGIC - **Serverless compute** OR **Standard compute on DBR 16.4+** OR **Dedicated compute on DBR 16.4+ with fine-grained access control filtering enabled**
# MAGIC - Permission to create **governed tags** (account admin) and **ABAC policies** (`MANAGE` on the securable)
# MAGIC - Ability to create UDFs (`CREATE FUNCTION`) in the target schema
# MAGIC
# MAGIC > **Getting Started:** Configure your catalog and schema in the widgets below, then click **Run All**.
# MAGIC > The notebook generates its own sample data — no external dependencies needed.
# MAGIC >
# MAGIC > **Note:** Because the current user may not be an account admin, governed-tag and policy creation cells are wrapped in try/except so the notebook continues even if a single operation is blocked by permissions. Review each cell's printed output — a message like `(skipped — insufficient privilege)` simply means you need additional grants to run that step in your environment.

# COMMAND ----------

dbutils.widgets.text("catalog", "lakemeter_catalog", "Catalog")
dbutils.widgets.text("schema", "abac_row_column_security", "Schema")
catalog = dbutils.widgets.get("catalog")
schema = dbutils.widgets.get("schema")
spark.sql(f"CREATE SCHEMA IF NOT EXISTS {catalog}.{schema}")
spark.sql(f"USE CATALOG {catalog}")
spark.sql(f"USE SCHEMA {schema}")
print(f"Using: {catalog}.{schema}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 1: Generate a Realistic FSI Banking Data Model
# MAGIC
# MAGIC To showcase **Attribute-Based Access Control (ABAC)** at scale, we need a data model that *resembles what a real bank looks like* — not just one toy table. In this section we build a small but realistic **Customer 360** footprint across five related tables.
# MAGIC
# MAGIC ### Why this shape of data?
# MAGIC
# MAGIC ABAC shines when the *same* sensitive attributes (PII, region, risk tier) appear across **many** tables. A single tagged policy should govern all of them — no per-table row filter functions, no copy-paste drift. To prove that, we need overlapping schemas and realistic joins.
# MAGIC
# MAGIC ### Tables we will create
# MAGIC
# MAGIC | Table | Rows | Purpose | Sensitive columns |
# MAGIC |---|---|---|---|
# MAGIC | `customers` | 500 | Master customer record with PII, region, risk rating | `ssn`, `email`, `phone` |
# MAGIC | `transactions` | 2,000 | Account-level transaction history | `account_number`, `amount` |
# MAGIC | `loans` | 300 | Outstanding and historical loans | `principal`, `default_risk` |
# MAGIC | `compliance_reviews` | 400 | AML / KYC / SOX audit records | `findings_summary` |
# MAGIC | `account_balances` | 500 | Current account balances by currency | `balance`, `account_id` |
# MAGIC
# MAGIC ### Realistic distributions
# MAGIC
# MAGIC > **Tip:** Real bank data is skewed. We model that intentionally — most customers are low-risk, most transactions are small, and most compliance checks pass. This makes the ABAC policies behave more like they would in production.
# MAGIC
# MAGIC - **Risk rating**: ~70% low, ~25% medium, ~5% high
# MAGIC - **Transaction amounts**: mostly < $500, occasional large transfers
# MAGIC - **Regions**: AMER (50%), EMEA (30%), APAC (20%)
# MAGIC - **Compliance outcomes**: ~85% pass, ~10% pending, ~5% fail

# COMMAND ----------

from pyspark.sql import functions as F
from pyspark.sql.types import StringType

# All tables land in the demo catalog/schema from the widget config
full_schema = f"{catalog}.{schema}"
print(f"Writing tables to: {full_schema}")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.1 `customers` — the master PII table
# MAGIC
# MAGIC This is the **anchor table** for the demo. Every other table joins back to it via `customer_id`. It carries the columns we'll tag as `pii` (SSN, email, phone) and the columns we'll use as ABAC *decision inputs* (`region`, `risk_rating`).
# MAGIC
# MAGIC | Column | Type | Notes |
# MAGIC |---|---|---|
# MAGIC | `customer_id` | string | `CUST-00001` format, primary key |
# MAGIC | `full_name` | string | Synthesized from first/last pools |
# MAGIC | `ssn` | string | Format `XXX-XX-XXXX` — **will be masked for analysts** |
# MAGIC | `email` | string | **PII — will be masked** |
# MAGIC | `phone` | string | **PII — will be masked** |
# MAGIC | `account_type` | string | savings / checking / credit / investment |
# MAGIC | `branch_code` | string | 4-digit branch identifier |
# MAGIC | `region` | string | AMER / EMEA / APAC — **drives row-level filter** |
# MAGIC | `kyc_status` | string | verified / pending / flagged |
# MAGIC | `risk_rating` | string | low / medium / high |
# MAGIC | `onboarded_date` | date | Customer onboarding timestamp |

# COMMAND ----------

first_names = ["James", "Mary", "John", "Patricia", "Robert", "Jennifer", "Michael", "Linda",
               "William", "Elizabeth", "David", "Barbara", "Richard", "Susan", "Joseph", "Jessica",
               "Thomas", "Sarah", "Charles", "Karen", "Raj", "Priya", "Wei", "Yuki", "Ahmed", "Fatima",
               "Carlos", "Sofia", "Liam", "Emma"]
last_names = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
              "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson",
              "Thomas", "Taylor", "Moore", "Jackson", "Martin", "Patel", "Chen", "Nakamura",
              "Okafor", "Silva", "Dubois", "Kowalski", "Rossi", "Singh", "Nguyen"]

customers = (
    spark.range(500).withColumnRenamed("id", "idx")
    .withColumn("customer_id", F.format_string("CUST-%05d", F.col("idx") + F.lit(1)))
    .withColumn("first_idx", F.abs(F.hash("idx")) % F.lit(len(first_names)))
    .withColumn("last_idx", F.abs(F.hash(F.col("idx") + F.lit(7919))) % F.lit(len(last_names)))
    .withColumn("first_name", F.element_at(F.array(*[F.lit(n) for n in first_names]), F.col("first_idx") + F.lit(1)))
    .withColumn("last_name", F.element_at(F.array(*[F.lit(n) for n in last_names]), F.col("last_idx") + F.lit(1)))
    .withColumn("full_name", F.concat_ws(" ", "first_name", "last_name"))
    .withColumn(
        "ssn",
        F.format_string(
            "%03d-%02d-%04d",
            F.abs(F.hash(F.col("idx") + F.lit(1))) % F.lit(900) + F.lit(100),
            F.abs(F.hash(F.col("idx") + F.lit(2))) % F.lit(90) + F.lit(10),
            F.abs(F.hash(F.col("idx") + F.lit(3))) % F.lit(9000) + F.lit(1000),
        ),
    )
    .withColumn("email", F.concat(F.lower(F.col("first_name")), F.lit("."), F.lower(F.col("last_name")),
                                   F.lit("@"), F.element_at(F.array(F.lit("gmail.com"), F.lit("outlook.com"),
                                                                     F.lit("bankmail.com"), F.lit("yahoo.com")),
                                                             (F.abs(F.hash("idx")) % F.lit(4) + F.lit(1)).cast("int"))))
    .withColumn(
        "phone",
        F.format_string(
            "+1-%03d-%03d-%04d",
            F.abs(F.hash(F.col("idx") + F.lit(11))) % F.lit(800) + F.lit(200),
            F.abs(F.hash(F.col("idx") + F.lit(13))) % F.lit(900) + F.lit(100),
            F.abs(F.hash(F.col("idx") + F.lit(17))) % F.lit(9000) + F.lit(1000),
        ),
    )
    .withColumn(
        "account_type",
        F.element_at(
            F.array(F.lit("savings"), F.lit("checking"), F.lit("credit"), F.lit("investment")),
            (F.abs(F.hash(F.col("idx") + F.lit(23))) % F.lit(4) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "branch_code",
        F.format_string("BR-%04d", F.abs(F.hash(F.col("idx") + F.lit(29))) % F.lit(50) + F.lit(1)),
    )
    .withColumn(
        "region_bucket",
        F.abs(F.hash(F.col("idx") + F.lit(31))) % F.lit(10),
    )
    .withColumn(
        "region",
        F.when(F.col("region_bucket") < F.lit(5), F.lit("AMER"))
        .when(F.col("region_bucket") < F.lit(8), F.lit("EMEA"))
        .otherwise(F.lit("APAC")),
    )
    .withColumn(
        "kyc_bucket",
        F.abs(F.hash(F.col("idx") + F.lit(37))) % F.lit(20),
    )
    .withColumn(
        "kyc_status",
        F.when(F.col("kyc_bucket") < F.lit(17), F.lit("verified"))
        .when(F.col("kyc_bucket") < F.lit(19), F.lit("pending"))
        .otherwise(F.lit("flagged")),
    )
    .withColumn(
        "risk_bucket",
        F.abs(F.hash(F.col("idx") + F.lit(41))) % F.lit(100),
    )
    .withColumn(
        "risk_rating",
        F.when(F.col("risk_bucket") < F.lit(70), F.lit("low"))
        .when(F.col("risk_bucket") < F.lit(95), F.lit("medium"))
        .otherwise(F.lit("high")),
    )
    .withColumn(
        "onboarded_date",
        F.date_add(F.lit("2018-01-01"), (F.abs(F.hash(F.col("idx") + F.lit(43))) % F.lit(2900)).cast("int")),
    )
    .drop("idx", "first_idx", "last_idx", "first_name", "last_name",
          "region_bucket", "kyc_bucket", "risk_bucket")
)

(customers.write
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{full_schema}.customers"))

print(f"Wrote {spark.table(f'{full_schema}.customers').count()} rows to {full_schema}.customers")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.2 `transactions` — the high-volume behavioral table
# MAGIC
# MAGIC Transactions are the **scale test** for ABAC. A single customer can have dozens of transactions, and this table typically contains the bulk of a bank's sensitive balance and merchant data.
# MAGIC
# MAGIC > **Why this matters for the demo:** We want to prove that when we tag the `account_number` column as PII **once** in the `customers` table, the tag *propagates* — or that a *separate* tag on `transactions.account_number` picks up the same policy automatically. No per-table rewiring.
# MAGIC
# MAGIC Amount distribution is deliberately skewed — most txns under $500, a long tail up to $50,000, with ~3% flagged as suspicious.

# COMMAND ----------

transactions = (
    spark.range(2000).withColumnRenamed("id", "idx")
    .withColumn("txn_id", F.format_string("TXN-%07d", F.col("idx") + F.lit(1)))
    .withColumn("customer_num", F.abs(F.hash(F.col("idx") + F.lit(53))) % F.lit(500) + F.lit(1))
    .withColumn("customer_id", F.format_string("CUST-%05d", F.col("customer_num")))
    .withColumn("account_number", F.format_string("ACCT-%010d", F.col("customer_num") * F.lit(100) + F.lit(7)))
    .withColumn("amount_bucket", F.abs(F.hash(F.col("idx") + F.lit(59))) % F.lit(100))
    .withColumn(
        "amount",
        F.when(F.col("amount_bucket") < F.lit(70), F.round(F.rand() * F.lit(500), 2))
        .when(F.col("amount_bucket") < F.lit(95), F.round(F.rand() * F.lit(5000) + F.lit(500), 2))
        .otherwise(F.round(F.rand() * F.lit(45000) + F.lit(5000), 2)),
    )
    .withColumn(
        "merchant",
        F.element_at(
            F.array(F.lit("Starbucks"), F.lit("Amazon"), F.lit("Whole Foods"), F.lit("Shell Gas"),
                    F.lit("Target"), F.lit("Delta Airlines"), F.lit("Netflix"), F.lit("Apple"),
                    F.lit("Best Buy"), F.lit("Uber"), F.lit("Wire Transfer"), F.lit("ATM Withdrawal"),
                    F.lit("Mortgage Payment"), F.lit("Utility Co")),
            (F.abs(F.hash(F.col("idx") + F.lit(61))) % F.lit(14) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "txn_type",
        F.element_at(
            F.array(F.lit("deposit"), F.lit("withdrawal"), F.lit("transfer"), F.lit("payment")),
            (F.abs(F.hash(F.col("idx") + F.lit(67))) % F.lit(4) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "channel",
        F.element_at(
            F.array(F.lit("ATM"), F.lit("online"), F.lit("branch"), F.lit("mobile")),
            (F.abs(F.hash(F.col("idx") + F.lit(71))) % F.lit(4) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "category",
        F.element_at(
            F.array(F.lit("groceries"), F.lit("travel"), F.lit("entertainment"), F.lit("utilities"),
                    F.lit("dining"), F.lit("transfer"), F.lit("cash"), F.lit("shopping")),
            (F.abs(F.hash(F.col("idx") + F.lit(73))) % F.lit(8) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "timestamp",
        F.from_unixtime(
            F.lit(1704067200)
            + (F.abs(F.hash(F.col("idx") + F.lit(79))) % F.lit(60 * 60 * 24 * 500)).cast("long"),
        ).cast("timestamp"),
    )
    .withColumn(
        "is_flagged",
        (F.abs(F.hash(F.col("idx") + F.lit(83))) % F.lit(100) < F.lit(3)),
    )
    .drop("idx", "customer_num", "amount_bucket")
)

(transactions.write
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{full_schema}.transactions"))

print(f"Wrote {spark.table(f'{full_schema}.transactions').count()} rows to {full_schema}.transactions")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.3 `loans` — the credit-risk table
# MAGIC
# MAGIC Loans introduce a **different sensitivity profile**: principal balances and default-risk scores are the type of data that should only be visible to credit-risk officers, not line-of-business analysts.
# MAGIC
# MAGIC > **Column masking scenario:** Later we'll define a policy that masks `principal` and `default_risk` for anyone not in a privileged group — using a tag, not a per-column function.
# MAGIC
# MAGIC We include **delinquent** loans on purpose (~8%) so the demo can show filtered views of troubled accounts.

# COMMAND ----------

loans = (
    spark.range(300).withColumnRenamed("id", "idx")
    .withColumn("loan_id", F.format_string("LOAN-%06d", F.col("idx") + F.lit(1)))
    .withColumn(
        "customer_id",
        F.format_string("CUST-%05d", F.abs(F.hash(F.col("idx") + F.lit(89))) % F.lit(500) + F.lit(1)),
    )
    .withColumn(
        "account_number",
        F.format_string("ACCT-%010d",
                        (F.abs(F.hash(F.col("idx") + F.lit(89))) % F.lit(500) + F.lit(1)) * F.lit(100) + F.lit(7)),
    )
    .withColumn("principal", F.round(F.rand() * F.lit(490000) + F.lit(10000), 2))
    .withColumn("interest_rate", F.round(F.rand() * F.lit(12) + F.lit(3), 2))
    .withColumn(
        "term_months",
        F.element_at(
            F.array(F.lit(12), F.lit(24), F.lit(36), F.lit(60), F.lit(120), F.lit(180), F.lit(360)),
            (F.abs(F.hash(F.col("idx") + F.lit(97))) % F.lit(7) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "collateral_type",
        F.element_at(
            F.array(F.lit("real_estate"), F.lit("vehicle"), F.lit("securities"),
                    F.lit("cash_deposit"), F.lit("unsecured")),
            (F.abs(F.hash(F.col("idx") + F.lit(101))) % F.lit(5) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn("default_risk", F.round(F.rand() * F.lit(100), 2))
    .withColumn(
        "origination_date",
        F.date_add(F.lit("2020-01-01"), (F.abs(F.hash(F.col("idx") + F.lit(103))) % F.lit(2000)).cast("int")),
    )
    .withColumn("status_bucket", F.abs(F.hash(F.col("idx") + F.lit(107))) % F.lit(100))
    .withColumn(
        "status",
        F.when(F.col("status_bucket") < F.lit(62), F.lit("active"))
        .when(F.col("status_bucket") < F.lit(92), F.lit("closed"))
        .otherwise(F.lit("delinquent")),
    )
    .drop("idx", "status_bucket")
)

(loans.write
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{full_schema}.loans"))

print(f"Wrote {spark.table(f'{full_schema}.loans').count()} rows to {full_schema}.loans")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.4 `compliance_reviews` — the audit trail
# MAGIC
# MAGIC Regulated banks must demonstrate AML/KYC/SOX/PCI-DSS controls. The `compliance_reviews` table is where auditors look first — and it's also where the **reviewer findings** are most sensitive.
# MAGIC
# MAGIC > **Session-aware policy idea:** An auditor role should see *all* findings text; everyone else should see a masked summary.
# MAGIC
# MAGIC Distribution: ~85% pass, ~10% pending, ~5% fail — realistic for a healthy controls environment.

# COMMAND ----------

reviewers = ["alice.auditor", "bob.compliance", "charlie.risk", "dana.aml", "eli.kyc", "fiona.sox"]
regulations = ["AML", "KYC", "PCI-DSS", "SOX", "GDPR"]
findings_pool = [
    "No exceptions identified.",
    "Documentation complete, controls effective.",
    "Minor: missing signature on one disclosure form.",
    "Finding: inconsistent transaction monitoring thresholds.",
    "Critical: SAR filing delay exceeded 30 days.",
    "Pending vendor response on data retention policy.",
    "Control operating effectively; no remediation required.",
    "Finding: user access not reviewed within quarterly cadence.",
]

compliance_reviews = (
    spark.range(400).withColumnRenamed("id", "idx")
    .withColumn("audit_id", F.format_string("AUD-%06d", F.col("idx") + F.lit(1)))
    .withColumn(
        "entity_type",
        F.element_at(
            F.array(F.lit("customer"), F.lit("transaction"), F.lit("loan"), F.lit("account")),
            (F.abs(F.hash(F.col("idx") + F.lit(109))) % F.lit(4) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "entity_id",
        F.format_string("ENT-%07d", F.abs(F.hash(F.col("idx") + F.lit(113))) % F.lit(9999999) + F.lit(1)),
    )
    .withColumn(
        "customer_id",
        F.format_string("CUST-%05d", F.abs(F.hash(F.col("idx") + F.lit(119))) % F.lit(500) + F.lit(1)),
    )
    .withColumn(
        "regulation",
        F.element_at(
            F.array(*[F.lit(r) for r in regulations]),
            (F.abs(F.hash(F.col("idx") + F.lit(127))) % F.lit(len(regulations)) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn("check_bucket", F.abs(F.hash(F.col("idx") + F.lit(131))) % F.lit(100))
    .withColumn(
        "check_status",
        F.when(F.col("check_bucket") < F.lit(85), F.lit("pass"))
        .when(F.col("check_bucket") < F.lit(95), F.lit("pending"))
        .otherwise(F.lit("fail")),
    )
    .withColumn(
        "reviewer",
        F.element_at(
            F.array(*[F.lit(r) for r in reviewers]),
            (F.abs(F.hash(F.col("idx") + F.lit(137))) % F.lit(len(reviewers)) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "review_date",
        F.date_add(F.lit("2024-01-01"), (F.abs(F.hash(F.col("idx") + F.lit(139))) % F.lit(600)).cast("int")),
    )
    .withColumn(
        "findings_summary",
        F.element_at(
            F.array(*[F.lit(f) for f in findings_pool]),
            (F.abs(F.hash(F.col("idx") + F.lit(149))) % F.lit(len(findings_pool)) + F.lit(1)).cast("int"),
        ),
    )
    .drop("idx", "check_bucket")
)

(compliance_reviews.write
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{full_schema}.compliance_reviews"))

print(f"Wrote {spark.table(f'{full_schema}.compliance_reviews').count()} rows to {full_schema}.compliance_reviews")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.5 `account_balances` — the current-state snapshot
# MAGIC
# MAGIC A snapshot of current balances per account. This table exists to prove a key ABAC point: **the same policy governs an OLTP-like state table and the OLAP transaction log**, because both expose `balance` / `account_id` columns that we can tag with the same attribute.
# MAGIC
# MAGIC | Column | Type | Sensitivity |
# MAGIC |---|---|---|
# MAGIC | `account_id` | string | PII (linked to customer) |
# MAGIC | `customer_id` | string | Foreign key to `customers` |
# MAGIC | `balance` | decimal | Masked for non-finance roles |
# MAGIC | `currency` | string | ISO currency code |
# MAGIC | `last_updated` | timestamp | Freshness indicator |

# COMMAND ----------

account_balances = (
    spark.range(500).withColumnRenamed("id", "idx")
    .withColumn("account_id", F.format_string("ACCT-%010d", (F.col("idx") + F.lit(1)) * F.lit(100) + F.lit(7)))
    .withColumn("customer_id", F.format_string("CUST-%05d", F.col("idx") + F.lit(1)))
    .withColumn("balance_bucket", F.abs(F.hash(F.col("idx") + F.lit(151))) % F.lit(100))
    .withColumn(
        "balance",
        F.when(F.col("balance_bucket") < F.lit(60), F.round(F.rand() * F.lit(10000), 2))
        .when(F.col("balance_bucket") < F.lit(90), F.round(F.rand() * F.lit(90000) + F.lit(10000), 2))
        .otherwise(F.round(F.rand() * F.lit(900000) + F.lit(100000), 2)),
    )
    .withColumn(
        "currency",
        F.element_at(
            F.array(F.lit("USD"), F.lit("EUR"), F.lit("GBP"), F.lit("JPY"), F.lit("SGD")),
            (F.abs(F.hash(F.col("idx") + F.lit(157))) % F.lit(5) + F.lit(1)).cast("int"),
        ),
    )
    .withColumn(
        "last_updated",
        F.from_unixtime(
            F.lit(1746057600)
            - (F.abs(F.hash(F.col("idx") + F.lit(163))) % F.lit(60 * 60 * 24 * 30)).cast("long"),
        ).cast("timestamp"),
    )
    .drop("idx", "balance_bucket")
)

(account_balances.write
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{full_schema}.account_balances"))

print(f"Wrote {spark.table(f'{full_schema}.account_balances').count()} rows to {full_schema}.account_balances")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.6 Data validation — sanity-check the generated model
# MAGIC
# MAGIC Before we start tagging and policy work, let's confirm the data looks right. We check:
# MAGIC
# MAGIC 1. **Row counts** for each table match expectations
# MAGIC 2. **Sample rows** to eyeball realism
# MAGIC 3. **Distribution summaries** for the key ABAC inputs (`region`, `risk_rating`, `check_status`, loan `status`)
# MAGIC
# MAGIC > **Why this matters:** If the region distribution is lopsided or risk ratings are all the same, the ABAC filters and masks we build next won't produce interesting before/after comparisons.

# COMMAND ----------

print("=" * 60)
print("ROW COUNTS")
print("=" * 60)
for t in ["customers", "transactions", "loans", "compliance_reviews", "account_balances"]:
    cnt = spark.table(f"{full_schema}.{t}").count()
    print(f"  {t:<22} {cnt:>8,} rows")

# COMMAND ----------

print("Sample: customers")
display(spark.table(f"{full_schema}.customers").limit(5))

# COMMAND ----------

print("Distribution: region")
display(
    spark.table(f"{full_schema}.customers")
    .groupBy("region")
    .count()
    .orderBy(F.desc("count"))
)

# COMMAND ----------

print("Distribution: risk_rating")
display(
    spark.table(f"{full_schema}.customers")
    .groupBy("risk_rating")
    .count()
    .orderBy(F.desc("count"))
)

# COMMAND ----------

print("Distribution: compliance check_status by regulation")
display(
    spark.table(f"{full_schema}.compliance_reviews")
    .groupBy("regulation", "check_status")
    .count()
    .orderBy("regulation", "check_status")
)

# COMMAND ----------

print("Distribution: loan status + average principal")
display(
    spark.table(f"{full_schema}.loans")
    .groupBy("status")
    .agg(
        F.count("*").alias("loan_count"),
        F.round(F.avg("principal"), 2).alias("avg_principal"),
        F.round(F.avg("default_risk"), 2).alias("avg_default_risk"),
    )
    .orderBy("status")
)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2: Governed Tags — The Controlled Vocabulary Behind ABAC
# MAGIC
# MAGIC ABAC policies match against **governed tags** — tags that are created at the *account* level with a fixed vocabulary. Ungoverned free-form tags don't qualify.
# MAGIC
# MAGIC ### Tags we're creating
# MAGIC
# MAGIC | Tag | Allowed values | Used for |
# MAGIC |---|---|---|
# MAGIC | `pii` | `ssn`, `ccn`, `email`, `phone`, `account_number`, `dob` | Drives column masks |
# MAGIC | `region_filter` | *(key only)* | Marks the column the row filter keys off of |
# MAGIC | `sensitivity` | `public`, `internal`, `confidential`, `restricted` | Governs fine-grained masking |
# MAGIC
# MAGIC > **Permission note:** Creating a governed tag requires **account admin** or account-level `CREATE` permission for tags. If you see `INSUFFICIENT_PRIVILEGE` below, request the grant from your Unity Catalog admin — but the rest of the notebook's flow still demonstrates the concept.
# MAGIC
# MAGIC **Why a controlled vocabulary?** ABAC's whole promise is that *one policy* matches *every column across every table* with a given tag. If tag values were free-form (`"ssn"`, `"SSN"`, `"social_security"`), that guarantee evaporates. Governed tags force the vocabulary to be canonical.

# COMMAND ----------

def safe_sql(label, stmt):
    """Run a DDL statement; print a one-line result and continue on permission errors."""
    try:
        spark.sql(stmt)
        print(f"  OK   — {label}")
        return True
    except Exception as e:
        msg = str(e).splitlines()[0][:160]
        print(f"  SKIP — {label}  ({msg})")
        return False

print("Creating governed tags (account-level operations)...")
safe_sql(
    "CREATE GOVERNED TAG pii",
    "CREATE GOVERNED TAG IF NOT EXISTS pii "
    "DESCRIPTION 'Type of PII in the column' "
    "VALUES ('ssn', 'ccn', 'email', 'phone', 'account_number', 'dob')",
)
safe_sql(
    "CREATE GOVERNED TAG region_filter",
    "CREATE GOVERNED TAG IF NOT EXISTS region_filter "
    "DESCRIPTION 'Column tagged here drives the regional row filter'",
)
safe_sql(
    "CREATE GOVERNED TAG sensitivity",
    "CREATE GOVERNED TAG IF NOT EXISTS sensitivity "
    "DESCRIPTION 'Data sensitivity classification' "
    "VALUES ('public', 'internal', 'confidential', 'restricted')",
)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 3: Assign Tags Across the Data Model
# MAGIC
# MAGIC Now we attach the governed tags to the securables that should be governed:
# MAGIC
# MAGIC - **PII columns** (`ssn`, `email`, `phone` on `customers`; `account_number` on `transactions`/`loans`; `account_id` on `account_balances`)
# MAGIC - **Region-filter column** (`region` on `customers`)
# MAGIC - **Schema-level sensitivity** (mark the whole demo schema as `confidential`)
# MAGIC
# MAGIC > **Inheritance rule (from the docs):** Tags cascade **catalog → schema → table**, but **never table → column**. If you want `has_tag()` in `MATCH COLUMNS` to fire, you *must* tag each column directly. Plan tag placement accordingly.
# MAGIC
# MAGIC The legacy syntax `ALTER TABLE ... ALTER COLUMN ... SET TAGS ('key' = 'value')` works on all DBR versions ≥ 13.3. The modern `SET TAG ON COLUMN ... key = value` requires 16.1+ and is interchangeable.

# COMMAND ----------

print("Tagging PII columns on customers...")
pii_bindings = [
    ("customers", "ssn",   "ssn"),
    ("customers", "email", "email"),
    ("customers", "phone", "phone"),
    ("transactions", "account_number", "account_number"),
    ("loans", "account_number", "account_number"),
    ("account_balances", "account_id", "account_number"),
]
for tbl, col, val in pii_bindings:
    safe_sql(
        f"tag {tbl}.{col} pii={val}",
        f"ALTER TABLE {catalog}.{schema}.{tbl} "
        f"ALTER COLUMN {col} SET TAGS ('pii' = '{val}')",
    )

print("\nTagging region-filter column...")
safe_sql(
    "tag customers.region region_filter",
    f"ALTER TABLE {catalog}.{schema}.customers "
    f"ALTER COLUMN region SET TAGS ('region_filter' = '')",
)

print("\nTagging schema sensitivity = confidential (cascades to every table)...")
safe_sql(
    "tag schema confidential",
    f"ALTER SCHEMA {catalog}.{schema} SET TAGS ('sensitivity' = 'confidential')",
)

# COMMAND ----------

# MAGIC %md
# MAGIC ### 3.1 Verify tag assignments
# MAGIC
# MAGIC Tags are first-class Unity Catalog objects, so you can audit them with plain SQL against `information_schema`. This view is the **single source of truth** a compliance officer would check during an audit.

# COMMAND ----------

try:
    tag_audit = spark.sql(f"""
        SELECT table_name, column_name, tag_name, tag_value
        FROM system.information_schema.column_tags
        WHERE catalog_name = '{catalog}' AND schema_name = '{schema}'
        ORDER BY table_name, column_name, tag_name
    """)
    print("All column tags currently active in the schema:")
    display(tag_audit)
except Exception as e:
    print(f"Could not read information_schema.column_tags — {str(e).splitlines()[0][:200]}")
    print("Falling back to SHOW TAGS per table...")
    for t in ["customers", "transactions", "loans"]:
        try:
            display(spark.sql(f"SHOW TAGS ON TABLE {catalog}.{schema}.{t}"))
        except Exception as inner:
            print(f"  SHOW TAGS ON {t}: {str(inner).splitlines()[0][:160]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 4: Create the UDFs That ABAC Policies Reference
# MAGIC
# MAGIC Unlike legacy column masks (where you write an inline expression), ABAC policies **reference a SQL UDF by name**. The UDF contains the masking logic; the policy binds the UDF to every column carrying a given tag.
# MAGIC
# MAGIC We'll create three UDFs:
# MAGIC
# MAGIC | UDF | Purpose | Signature |
# MAGIC |---|---|---|
# MAGIC | `mask_last_4` | Show only the last N chars of a string | `(val STRING, n INT) → STRING` |
# MAGIC | `mask_email` | Preserve domain but hide the local part | `(email STRING) → STRING` |
# MAGIC | `region_allowed` | Row filter — allow if the caller's group matches the row's region | `(row_region STRING) → BOOLEAN` |
# MAGIC
# MAGIC > **Best practice:** Keep UDFs **deterministic**, **read-only**, and **SQL-native** for optimizer inlining. Python UDFs work but can't be inlined — expect slower scans.
# MAGIC
# MAGIC The `region_allowed` UDF uses `is_account_group_member()` — a built-in that returns `true` if the current session's identity is in the named workspace/account group. This is the **standard, scalable** way to implement role-based access inside ABAC policies.

# COMMAND ----------

safe_sql(
    "create UDF mask_last_4",
    f"""
    CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_last_4(val STRING, n INT)
    RETURNS STRING
    RETURN CASE
      WHEN val IS NULL THEN NULL
      WHEN length(val) <= n THEN repeat('*', length(val))
      ELSE concat(repeat('*', length(val) - n), right(val, n))
    END
    """,
)

safe_sql(
    "create UDF mask_email",
    f"""
    CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_email(email STRING)
    RETURNS STRING
    RETURN CASE
      WHEN email IS NULL THEN NULL
      WHEN instr(email, '@') = 0 THEN '***'
      ELSE concat('***@', substring_index(email, '@', -1))
    END
    """,
)

safe_sql(
    "create UDF region_allowed",
    f"""
    CREATE OR REPLACE FUNCTION {catalog}.{schema}.region_allowed(row_region STRING)
    RETURNS BOOLEAN
    RETURN
      is_account_group_member('account admins')
      OR is_account_group_member('global_risk_officers')
      OR (is_account_group_member('apac_managers') AND row_region = 'APAC')
      OR (is_account_group_member('emea_managers') AND row_region = 'EMEA')
      OR (is_account_group_member('amer_managers') AND row_region = 'AMER')
    """,
)

print("\nListing UDFs in the schema:")
display(spark.sql(f"SHOW USER FUNCTIONS IN {catalog}.{schema}"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 5: Create the ABAC Policies
# MAGIC
# MAGIC Now the payoff. We create **two** schema-level policies that together cover the whole data model:
# MAGIC
# MAGIC | Policy | Type | What it does |
# MAGIC |---|---|---|
# MAGIC | `mask_pii_columns` | `COLUMN MASK` | Any column tagged `pii` anywhere under this schema is masked via `mask_last_4` for everyone except `pii_readers` |
# MAGIC | `regional_row_filter` | `ROW FILTER` | Any table carrying a `region_filter`-tagged column is filtered to the caller's regional allowance |
# MAGIC
# MAGIC The policy body uses:
# MAGIC - `TO \`account users\`` — who the policy applies to
# MAGIC - `EXCEPT <group>` — who is exempt from the policy
# MAGIC - `FOR TABLES` — scope to tables (not views)
# MAGIC - `MATCH COLUMNS has_tag_value('pii', ...) AS alias` — which column(s) to bind
# MAGIC - `ON COLUMN alias` — target of the mask
# MAGIC - `USING COLUMNS (...)` — UDF arguments
# MAGIC
# MAGIC > **Zero-maintenance scaling:** Because both policies are attached at the **schema**, any new table added to this schema that carries a `pii` or `region_filter` tag is *automatically* protected. No `ALTER TABLE` needed.

# COMMAND ----------

print("Creating COLUMN MASK policy (masks any pii-tagged column)...")
safe_sql(
    "policy mask_pii_columns",
    f"""
    CREATE OR REPLACE POLICY mask_pii_columns
    ON SCHEMA {catalog}.{schema}
    COMMENT 'Mask any column tagged pii — exempts pii_readers'
    COLUMN MASK {catalog}.{schema}.mask_last_4
    TO `account users`
    EXCEPT `pii_readers`
    FOR TABLES
    MATCH COLUMNS has_tag('pii') AS pii_col
    ON COLUMN pii_col
    USING COLUMNS (4)
    """,
)

print("\nCreating ROW FILTER policy (hides rows outside caller's region)...")
safe_sql(
    "policy regional_row_filter",
    f"""
    CREATE OR REPLACE POLICY regional_row_filter
    ON SCHEMA {catalog}.{schema}
    COMMENT 'Branch managers see only their region; risk officers see all'
    ROW FILTER {catalog}.{schema}.region_allowed
    TO `account users`
    FOR TABLES
    MATCH COLUMNS has_tag('region_filter') AS rgn
    USING COLUMNS (rgn)
    """,
)

# COMMAND ----------

# MAGIC %md
# MAGIC ### 5.1 Inspect what we just created
# MAGIC
# MAGIC `SHOW POLICIES` lists what's attached at a given securable. `SHOW EFFECTIVE POLICIES` on a table tells you what *actually applies* — accounting for inheritance up the catalog/schema/table chain.

# COMMAND ----------

print("SHOW POLICIES ON SCHEMA — policies attached at the schema level:")
try:
    display(spark.sql(f"SHOW POLICIES ON SCHEMA {catalog}.{schema}"))
except Exception as e:
    print(f"  {str(e).splitlines()[0][:200]}")

print("\nSHOW EFFECTIVE POLICIES ON TABLE customers — what actually applies after inheritance:")
try:
    display(spark.sql(f"SHOW EFFECTIVE POLICIES ON TABLE {catalog}.{schema}.customers"))
except Exception as e:
    print(f"  {str(e).splitlines()[0][:200]}")

print("\nSHOW EFFECTIVE POLICIES ON TABLE transactions:")
try:
    display(spark.sql(f"SHOW EFFECTIVE POLICIES ON TABLE {catalog}.{schema}.transactions"))
except Exception as e:
    print(f"  {str(e).splitlines()[0][:200]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 6: See the Policies in Action
# MAGIC
# MAGIC Because the current job principal is (most likely) part of `account users` but **not** in `pii_readers` or any of the regional-manager groups (`apac_managers`, `emea_managers`, etc.), both policies should engage:
# MAGIC
# MAGIC - Every `pii`-tagged column is masked to its last 4 characters
# MAGIC - Every row-filtered table returns **zero rows** unless the caller is in `account admins` or `global_risk_officers`
# MAGIC
# MAGIC > **What this proves:** The policies aren't attached to a specific query — they're woven into the **query plan** by Unity Catalog before execution. Any SELECT against these tables — no matter how it was authored — goes through the same mask and filter.
# MAGIC
# MAGIC ### Expected behavior
# MAGIC
# MAGIC | Role the job is running as | `ssn` column | Row count of `customers` |
# MAGIC |---|---|---|
# MAGIC | Account admin | Unmasked | All 500 rows |
# MAGIC | `pii_readers` | Unmasked | Filtered by region (if any) |
# MAGIC | Ordinary `account users` | `********1234` | 0 (unless in an `*_managers` group) |

# COMMAND ----------

print("Query customers as the current session sees it (PII masked + region filter applied):")
try:
    display(spark.sql(f"""
        SELECT customer_id, full_name, ssn, email, phone, region, risk_rating
        FROM {catalog}.{schema}.customers
        LIMIT 10
    """))
except Exception as e:
    print(f"Query failed — {str(e).splitlines()[0][:200]}")

print("\nQuery transactions — account_number should be masked:")
try:
    display(spark.sql(f"""
        SELECT txn_id, customer_id, account_number, merchant, amount
        FROM {catalog}.{schema}.transactions
        LIMIT 10
    """))
except Exception as e:
    print(f"Query failed — {str(e).splitlines()[0][:200]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 6.1 Count rows under the row filter
# MAGIC
# MAGIC A quick cardinality check tells us whether the row filter is active for our session.

# COMMAND ----------

print("Row counts under the row filter for the current session:")
for t in ["customers", "transactions", "loans", "compliance_reviews", "account_balances"]:
    try:
        cnt = spark.sql(f"SELECT COUNT(*) AS c FROM {catalog}.{schema}.{t}").collect()[0]["c"]
        print(f"  {t:<22} {cnt:>8,} rows visible")
    except Exception as e:
        print(f"  {t:<22} ERROR  {str(e).splitlines()[0][:160]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 7: The Big Idea — Add a New Table, Get Policies for Free
# MAGIC
# MAGIC The most important test of any governance system: **what happens when a new table lands?** In traditional RLS/CM, a new table is unprotected until someone remembers to run `SET MASK`. That's the exact scenario that generates headlines.
# MAGIC
# MAGIC With ABAC:
# MAGIC
# MAGIC 1. New table is created → inherits the schema's existing policies
# MAGIC 2. A column in the new table is tagged `pii` → the existing column-mask policy engages automatically
# MAGIC 3. Zero policy changes, zero alter-table statements
# MAGIC
# MAGIC Let's prove it by creating a `card_applications` table *after* the policies are already in place.

# COMMAND ----------

print("Creating a BRAND NEW table after the policies are already attached...")
spark.sql(f"""
    CREATE OR REPLACE TABLE {catalog}.{schema}.card_applications (
        application_id  STRING,
        customer_id     STRING,
        applicant_ssn   STRING,
        applicant_email STRING,
        card_type       STRING,
        region          STRING,
        status          STRING
    )
""")
spark.sql(f"""
    INSERT INTO {catalog}.{schema}.card_applications VALUES
      ('APP-0001', 'CUST-00042', '123-45-6789', 'jane.doe@bankmail.com',  'platinum', 'APAC', 'approved'),
      ('APP-0002', 'CUST-00088', '987-65-4321', 'bob.smith@gmail.com',    'rewards',  'EMEA', 'pending'),
      ('APP-0003', 'CUST-00217', '555-00-1234', 'carol.x@outlook.com',    'student',  'AMER', 'approved'),
      ('APP-0004', 'CUST-00333', '222-22-2222', 'dave@bankmail.com',      'business', 'AMER', 'declined')
""")
print("Seeded 4 rows into card_applications")

print("\nTagging applicant_ssn / applicant_email / region — policies should apply instantly...")
safe_sql(
    "tag applicant_ssn",
    f"ALTER TABLE {catalog}.{schema}.card_applications ALTER COLUMN applicant_ssn SET TAGS ('pii' = 'ssn')",
)
safe_sql(
    "tag applicant_email",
    f"ALTER TABLE {catalog}.{schema}.card_applications ALTER COLUMN applicant_email SET TAGS ('pii' = 'email')",
)
safe_sql(
    "tag region filter",
    f"ALTER TABLE {catalog}.{schema}.card_applications ALTER COLUMN region SET TAGS ('region_filter' = '')",
)

print("\nEffective policies on the new table:")
try:
    display(spark.sql(f"SHOW EFFECTIVE POLICIES ON TABLE {catalog}.{schema}.card_applications"))
except Exception as e:
    print(f"  {str(e).splitlines()[0][:200]}")

print("\nSELECT from the new table — without touching the policy, it is already protected:")
try:
    display(spark.sql(f"SELECT * FROM {catalog}.{schema}.card_applications"))
except Exception as e:
    print(f"  {str(e).splitlines()[0][:200]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 8: Day-2 Governance Dashboard
# MAGIC
# MAGIC The single most common question a compliance officer asks on day 90:
# MAGIC
# MAGIC > *"Show me every policy, every tagged column, and every protected table — and prove the policies are still attached."*
# MAGIC
# MAGIC Here's the audit one-pager. It combines `information_schema.column_tags`, `information_schema.table_tags`, and per-table `SHOW EFFECTIVE POLICIES` calls.
# MAGIC
# MAGIC > **Tip:** Wire this query to a scheduled Lakeview dashboard. Any **increase** in un-tagged sensitive columns is a governance regression. Any **decrease** in effective policies without a change-management ticket is a red flag.

# COMMAND ----------

print("=" * 70)
print("SECTION A — Tag coverage across the schema")
print("=" * 70)
try:
    display(spark.sql(f"""
        SELECT table_name, column_name, tag_name, tag_value
        FROM system.information_schema.column_tags
        WHERE catalog_name = '{catalog}' AND schema_name = '{schema}'
        ORDER BY table_name, column_name, tag_name
    """))
except Exception as e:
    print(f"  {str(e).splitlines()[0][:200]}")

print("\n" + "=" * 70)
print("SECTION B — Columns that LOOK like PII but are NOT tagged (backlog)")
print("=" * 70)
try:
    display(spark.sql(f"""
        WITH pii_signal AS (
          SELECT table_name, column_name
          FROM system.information_schema.columns
          WHERE table_catalog = '{catalog}' AND table_schema = '{schema}'
            AND lower(column_name) RLIKE '(ssn|tax|passport|license|dob|birth|email|phone|acct|account)'
        ),
        tagged AS (
          SELECT DISTINCT table_name, column_name
          FROM system.information_schema.column_tags
          WHERE catalog_name = '{catalog}' AND schema_name = '{schema}' AND tag_name = 'pii'
        )
        SELECT p.table_name, p.column_name, 'UNTAGGED — NEEDS REVIEW' AS status
        FROM pii_signal p LEFT ANTI JOIN tagged t USING (table_name, column_name)
        ORDER BY p.table_name, p.column_name
    """))
except Exception as e:
    print(f"  {str(e).splitlines()[0][:200]}")

print("\n" + "=" * 70)
print("SECTION C — Effective policies per table (DESCRIBE-level proof)")
print("=" * 70)
for t in ["customers", "transactions", "loans", "compliance_reviews",
          "account_balances", "card_applications"]:
    print(f"\n--- {t} ---")
    try:
        display(spark.sql(f"SHOW EFFECTIVE POLICIES ON TABLE {catalog}.{schema}.{t}"))
    except Exception as e:
        print(f"  {str(e).splitlines()[0][:200]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ---
# MAGIC ## Summary & Key Takeaways
# MAGIC
# MAGIC | What We Did | Why It Matters |
# MAGIC |---|---|
# MAGIC | Generated a 5-table FSI Customer 360 model | ABAC only shines across multiple tables — a single toy table doesn't exercise tag-driven scaling |
# MAGIC | Created **governed tags** `pii`, `region_filter`, `sensitivity` | Governed tags give you a **controlled vocabulary** that policies can match reliably |
# MAGIC | Tagged columns across 6 tables with `pii` or `region_filter` | Tagging is the **governance contract** — it marks what data is sensitive without knowing which policies exist |
# MAGIC | Authored 3 deterministic SQL UDFs (`mask_last_4`, `mask_email`, `region_allowed`) | UDFs are the **policy implementation** — write once, used by every policy that references them |
# MAGIC | Created 2 schema-scoped ABAC policies (one mask, one row filter) | **One policy, many tables** — and the policies cascade to newly tagged objects automatically |
# MAGIC | Added a brand-new `card_applications` table *after* the policies | Proves that ABAC is **zero-maintenance-on-new-tables** — the #1 win over legacy RLS/CM |
# MAGIC | Built a governance audit scorecard from `information_schema` | Turns "are we compliant?" from a quarterly spreadsheet exercise into a one-query answer |
# MAGIC
# MAGIC ### Production Checklist
# MAGIC
# MAGIC > Before deploying ABAC in production, ensure:
# MAGIC > 1. **Runtime compatibility** — All consumers on **Serverless**, **DBR 16.4+**, or **Dedicated 16.4+ with fine-grained access control filtering**. Older clusters bypass ABAC policies.
# MAGIC > 2. **Governed-tag vocabulary is vetted** — Treat the tag catalog like an API contract. Changes break policies silently if a value disappears.
# MAGIC > 3. **Group strategy is in place** — ABAC policies key off `is_account_group_member()`. Make sure HR onboarding/offboarding propagates to the account-level groups referenced in your UDFs.
# MAGIC > 4. **Tag-change propagation delay is documented** — Tag changes take **several minutes** to take effect. Don't expect same-second visibility changes.
# MAGIC > 5. **Failure modes are understood** — Dropping a UDF or governed tag referenced by an active policy causes queries to **fail closed** (error) rather than silently revealing data.
# MAGIC > 6. **Delta Sharing, time travel, clones** — Each has special rules under ABAC. The share owner / time-travel caller must be exempted via `EXCEPT`, or the operation fails.
# MAGIC > 7. **Derivative assets aren't auto-protected** — Vector search indexes built from ABAC-protected tables do **not** inherit the policies. Verify derived artifacts separately.
# MAGIC
# MAGIC ### Further Reading
# MAGIC
# MAGIC - [ABAC Official Documentation](https://docs.databricks.com/aws/en/data-governance/unity-catalog/abac/)
# MAGIC - [Unity Catalog Best Practices](https://docs.databricks.com/en/data-governance/unity-catalog/best-practices.html)
# MAGIC - [Legacy Row Filters and Column Masks](https://docs.databricks.com/en/data-governance/unity-catalog/row-and-column-filters.html)
# MAGIC - [Governed Tags reference](https://docs.databricks.com/en/data-governance/unity-catalog/tags.html)

# COMMAND ----------

# Uncomment to clean up — drops policies, UDFs, and the demo schema
# try:
#     spark.sql(f"DROP POLICY IF EXISTS mask_pii_columns ON SCHEMA {catalog}.{schema}")
# except Exception as e:
#     print(f"drop policy mask_pii_columns: {str(e).splitlines()[0][:160]}")
# try:
#     spark.sql(f"DROP POLICY IF EXISTS regional_row_filter ON SCHEMA {catalog}.{schema}")
# except Exception as e:
#     print(f"drop policy regional_row_filter: {str(e).splitlines()[0][:160]}")
# spark.sql(f"DROP SCHEMA IF EXISTS {catalog}.{schema} CASCADE")
# print(f"Cleaned up {catalog}.{schema}")

# COMMAND ----------

print("DEMO_NOTEBOOK_COMPLETE")
