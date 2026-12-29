type: added

You can now run the pull request check with a single `uses: piyushkumarjiit/arch-indexer@<sha>` step in your own workflow job, without repeating the version. When the job cannot post a PR comment, such as on a fork, the report goes to the job summary instead.
