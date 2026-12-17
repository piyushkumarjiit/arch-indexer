type: added

Indexing now records Socket.IO event handlers and background-job roots for SAQ, arq, Celery, APScheduler, node-cron, croner, Bree, Loco workers and tasks, and Go cron schedulers, and links each one to its handler so `query reach` can follow it.
