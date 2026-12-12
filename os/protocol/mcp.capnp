@0xbf2a64c4897f101a;

using Rust = import "/capnp/rust.capnp";

struct Error {
  reasonCode @0 :Int32;
  message @1 :Text;
}

struct InferRequest {
  model @0 :Text;
  prompt @1 :Text;
  temperature @2 :Float32;
  maxTokens @3 :Int32;
}

struct InferResponse {
  id @0 :Text;
  text @1 :Text;
  tokensUsed @2 :Int32;
  error @3 :Error;
}

struct VerifyRequest {
  artifactUri @0 :Text;
  expectedHash @1 :Text;
}

struct VerifyResponse {
  verified @0 :Bool;
  hash @1 :Text;
  error @2 :Error;
}

interface McpService {
  infer @0 (request :InferRequest) -> (response :InferResponse);
  verify @1 (request :VerifyRequest) -> (response :VerifyResponse);
}
