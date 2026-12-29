# TACACS+ E2E Interoperability Matrix

| Scenario | usg-tacacs | tac_plus | Match |
|----------|:----------:|:--------:|:-----:|
| valid_auth | PASS | PASS | YES |
| invalid_password | PASS | PASS | YES |
| unknown_user | PASS | PASS | YES |
| empty_credentials | PASS | PASS | YES |
| long_credentials | PASS | PASS | YES |
| secret_mismatch | PASS | PASS | YES |
| author_permit | PASS | PASS | YES |
| author_deny | PASS | PASS | YES |
| acct_start_stop | PASS | PASS | YES |
| acct_text_task_id | PASS | PASS | YES |
| malformed_packet | PASS | PASS | YES |
| truncated_packet | PASS | PASS | YES |
| invalid_length | PASS | PASS | YES |
| concurrent_burst | PASS | PASS | YES |
