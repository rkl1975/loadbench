fn before_request(req) {
  let ts = unix_timestamp_ms().to_string();
  let key = req.get_var("signing_key");
  if key == "" {
    key = "example-demo-hmac-key";
  }
  let sig = hmac_sha256_hex(key, ts + ":" + req.path + ":" + req.body);
  req.set_header("x-request-timestamp", ts);
  req.set_header("x-signature", sig);
}
