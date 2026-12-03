type: fixed

Outbound HTTP calls now link only to the host the calling function or file actually binds, so URLs in comments, log messages, header setters and string checks no longer create false external sinks, and a sidecar edge points at the method that binds it. Frontend `fetch`/`axios` calls whose URL is not an absolute `http(s)://host` literal no longer produce a generic `ext:http` sink.
