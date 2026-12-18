# NovaRetail 10-Minute Demo

1. **Start**: run `docker compose up --build` or `make run`.
2. **Seed**: run `make demo` to seed users and generate traffic.
3. **Console**: open `/console`, sign in as `admin@novaretail.com`.
4. **PEP and PDP**: open Playground and submit a card-number prompt.
5. **Repository**: open Policies, create a version, edit YAML, and validate it.
6. **Shadow mode**: submit and approve the version, then start a shadow run.
7. **Decision logs**: open the denied credential request and inspect its evidence drawer.
8. **Exceptions**: request an exception from the log and approve it as the approver.
9. **Retry**: return to Playground and demonstrate the exception changes the effect.
10. **Compliance**: download the JSON evidence pack and verify the hash chain.

Use the rollback screen to restore the previous active version after publication.
