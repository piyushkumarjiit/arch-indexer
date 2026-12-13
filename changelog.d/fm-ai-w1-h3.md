type: changed

boto3 and aioboto3 clients and resources are now attributed to the specific AWS service they create (Amazon S3, DynamoDB, SQS, SNS, Kinesis or SES) from the service-name argument, and `.arch-indexer.toml` rules can use the new `match.call_arg` matcher to classify other calls by their argument. boto3/aioboto3 usage whose service cannot be resolved now maps to `ds:aws` ("AWS SDK") instead of `ds:s3`. New built-in rules also detect ClickHouse, Sentry, Python `emails.message`, and Literal AI.
