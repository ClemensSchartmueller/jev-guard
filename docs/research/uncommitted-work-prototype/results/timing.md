| checkout | committed files | changed by developer | ignored files | first snapshot | one snapshot (median / p90) | with ignored folder marked disposable | parse and decide |
|---|---|---|---|---|---|---|---|
| small | 100 | 5 | 0 | 15 ms | 10 / 10 ms | - | 0.05 ms |
| medium | 5000 | 50 | 0 | 46 ms | 37 / 40 ms | - | 0.13 ms |
| medium with node_modules | 5000 | 50 | 30000 | 1212 ms | 292 / 329 ms | 37 / 39 ms | 52.15 ms |
| large | 50000 | 200 | 0 | 212 ms | 121 / 158 ms | - | 0.33 ms |
| no Git, 5,000 files | 0 | 5000 | 0 | 303 ms | 135 / 278 ms | - | 21.21 ms |

The comparing variants need two snapshots per shell command, one before and one after. The plain rule needs one, and only for commands it recognises as destructive. n = 15 snapshots per row, warm disk cache, 4 cores shared with other work.
