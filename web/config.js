// Where the live checker sends its requests. Leave empty when the API is served
// from the same origin as this page. For Cloudflare Pages + Fly, set it to the
// Fly app's address, for example "https://pq-auth-gap-api.fly.dev".
window.PQ_API_BASE = "https://pq-auth-gap-api.fly.dev";

// Where the page loads its results from. Leave unset to use latest.json next to
// this page. Set it when the page is hosted apart from the daily scan.
// window.PQ_DATA_URL = "https://raw.githubusercontent.com/krisselberg/pq-auth-gap/main/web/latest.json";
