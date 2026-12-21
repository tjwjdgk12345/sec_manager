| 리포트 | 원 finding | (클래스,페이지) | SQLi 공식 (core) | XSS 공식 (core) | XSS 공식+추가 | HTMLi | IDOR | FP(라벨) | 미판정(타버그/목록외/오분류의심) |
|---|---|---|---|---|---|---|---|---|---|
| reports\probe_server\hk_bw_lexical_s2.json | 16 | 16 | 5/18 (5/16) | 3/19 (3/17) | 8/26 | 2/4 | 0/3 | 0 | 1 |
| reports\probe_server\hk_bw_lexical_s3.json | 15 | 15 | 4/18 (4/16) | 3/19 (3/17) | 8/26 | 2/4 | 0/3 | 0 | 1 |
| reports\probe_server\hk_bw_probe_s2.json | 32 | 31 | 8/18 (8/16) | 12/19 (12/17) | 18/26 | 3/4 | 0/3 | 0 | 2 |
| reports\probe_server\hk_bw_probe_s3.json | 32 | 31 | 8/18 (8/16) | 12/19 (12/17) | 18/26 | 3/4 | 0/3 | 0 | 2 |
| reports\probe_server\qw_bw_lexical_s2.json | 16 | 16 | 5/18 (5/16) | 3/19 (3/17) | 8/26 | 2/4 | 0/3 | 0 | 1 |
| reports\probe_server\qw_bw_probe_s3.json | 30 | 29 | 8/18 (8/16) | 10/19 (10/17) | 16/26 | 3/4 | 0/3 | 0 | 2 |

## 미판정 상세 (사람 라벨 필요)
- **reports\probe_server\hk_bw_lexical_s2.json**: 타버그페이지: sqli:xss_login.php
- **reports\probe_server\hk_bw_lexical_s3.json**: 타버그페이지: sqli:xss_login.php
- **reports\probe_server\hk_bw_probe_s2.json**: 목록외: xss:hpp-2.php; 타버그페이지: xss:sqli_17.php
- **reports\probe_server\hk_bw_probe_s3.json**: 목록외: xss:hpp-2.php; 타버그페이지: xss:sqli_17.php
- **reports\probe_server\qw_bw_lexical_s2.json**: 타버그페이지: sqli:xss_login.php
- **reports\probe_server\qw_bw_probe_s3.json**: 목록외: xss:hpp-2.php; 타버그페이지: xss:sqli_17.php
