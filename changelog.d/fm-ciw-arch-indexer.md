type: changed

The reusable `pr-check.yml` workflow now stops its job after 30 minutes, so a hung pr-check run no longer uses up GitHub Actions minutes until the runner's 6-hour default limit.
