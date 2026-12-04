;; Source for the `wasm_inline` module used by examples/wasm-hook.yaml (ABI v1).
;; Assemble with any WAT assembler (for example `wasm-tools parse` or `wat2wasm`) and
;; base64-encode the result for `wasm_inline`, or point `wasm_path` at the .wasm file.
;;
;; Sets the request header `x-hook: wasm` in before_request and returns 0 (continue).
(module
  (import "loadbench" "req_set_header"
    (func $req_set_header (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "x-hook")
  (data (i32.const 16) "wasm")
  (func (export "before_request") (result i32)
    (drop (call $req_set_header (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 4)))
    (i32.const 0)))
