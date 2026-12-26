# CERT-SLM-Dataset-v1 — Dataset Analysis

## Split: train

- Records: 721,303
- Unique users: 2,100
- Class distribution: {'0': 720255, '1': 1048}
- Suspicious rate: 0.14529%
- Scenario distribution: {'0': 720255, '1': 116, '2': 881, '3': 12, '4': 39}
- Date range: 2010-01-02 to 2011-06-02
- Missing values by column: none
- Fully duplicate records: 0
- Duplicate records ignoring user/date identity (same features+label from different user/day): 506979

## Split: validation

- Records: 154,801
- Unique users: 450
- Class distribution: {'0': 154621, '1': 180}
- Suspicious rate: 0.11628%
- Scenario distribution: {'0': 154621, '1': 32, '2': 146, '3': 2}
- Date range: 2010-01-02 to 2011-06-01
- Missing values by column: none
- Fully duplicate records: 0
- Duplicate records ignoring user/date identity (same features+label from different user/day): 92156

## Split: test

- Records: 154,303
- Unique users: 450
- Class distribution: {'0': 154081, '1': 222}
- Suspicious rate: 0.14387%
- Scenario distribution: {'0': 154081, '1': 12, '2': 202, '3': 8}
- Date range: 2010-01-02 to 2011-06-01
- Missing values by column: none
- Fully duplicate records: 0
- Duplicate records ignoring user/date identity (same features+label from different user/day): 97497

## Cross-split leakage checks

- User overlap between splits: {'train_vs_validation': 0, 'train_vs_test': 0, 'validation_vs_test': 0}
  (0 confirms the provider's user-disjoint split claim; this project did not re-split by hand, it validates the provided splits.)

- Date ranges per split: {'train': ['2010-01-02', '2011-06-02'], 'validation': ['2010-01-02', '2011-06-01'], 'test': ['2010-01-02', '2011-06-01']}
  Splits overlap in calendar time (the split is user-disjoint, not time-disjoint). A pure chronological holdout was not used because it is not how the provider split the data; evaluating on provider-defined, user-disjoint splits still prevents a model from memorizing a specific user's baseline behavior and being tested on that same user.

- Exact feature+label row overlap between train and validation: 24,841 rows (16.05% of validation). With only 15 low-cardinality integer features, some incidental overlap is expected even for genuinely different user-days and is not itself proof of leakage; user-level disjointness is the relevant leakage guard here.

- Exact feature+label row overlap between train and test: 24,736 rows (16.03% of test). With only 15 low-cardinality integer features, some incidental overlap is expected even for genuinely different user-days and is not itself proof of leakage; user-level disjointness is the relevant leakage guard here.
