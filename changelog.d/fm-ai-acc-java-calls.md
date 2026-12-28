type: fixed

Java: feed package-qualified call facts and resolved `RestTemplate`, `WebClient` (including `WebClient.Builder`), `RestClient`, and `java.net.http.HttpClient` calls into outbound boundary detection, and treat `@FeignClient` interfaces as outbound HTTP calls rather than incoming routes.
