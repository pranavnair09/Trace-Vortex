# Datasets used

Source: Wazuh alert exports (CSV) provided by the project owner. Original link and license: to be filled in.
Labels: MITRE ID tagged by Wazuh rules (first ID only). These are rule tags, not manually verified ground truth.

| File | Rows | Windows events used | Normal |
|---|---|---|---|
| 01-03-December.csv | 8838 | 7509 | 1641 |
| 03-04-December.csv | 7291 | 6833 | 2510 |
| 07-10-December.csv | 9185 | 7793 | 2761 |

Sysmon XML sample (win-log-sample): unlabelled, used only to test the parser.

## Evaluation (leave one file out, unseen event texts only)

```
model          test_file  test_events  precision  recall    f1  technique_accuracy
   dt 01-03-December.csv         3058      0.998   0.988 0.993               0.922
   rf 01-03-December.csv         3058      0.998   1.000 0.999               0.929
   dt 03-04-December.csv         2135      0.948   1.000 0.974               0.922
   rf 03-04-December.csv         2135      0.948   1.000 0.974               0.872
   dt 07-10-December.csv         2298      0.999   0.999 0.999               0.997
   rf 07-10-December.csv         2298      0.999   1.000 1.000               0.956

       precision  recall     f1  technique_accuracy
model                                              
dt         0.982   0.996  0.989               0.947
rf         0.982   1.000  0.991               0.919
```

Rows in samples/ and training_data.csv.gz are masked (users in paths, emails, IPs, SIDs, GUIDs). Check for remaining names before sharing.