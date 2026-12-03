require "./spec_helper"
require "process"

# `LibCrypto` is shared with the standard library and other shards. Each
# fixture compiles jose next to a foreign binding of the same OpenSSL
# symbols; a clash is a compile error, so the compiler's exit status is
# the verdict.
private FIXTURES = Path[__DIR__, "fixtures", "lib_compat"]

private def compile(fixture : String) : {success: Bool, output: String}
  output = IO::Memory.new
  status = Process.run(
    "crystal", ["build", "--no-codegen", FIXTURES.join(fixture).to_s],
    output: output, error: output,
  )
  {success: status.success?, output: output.to_s}
end

describe "LibCrypto bindings" do
  it "reuse bindings another shard declared before jose" do
    result = compile("declared_before.cr")
    fail result[:output] unless result[:success]
  end

  it "accept Void* bindings another shard declares after jose" do
    result = compile("declared_after.cr")
    fail result[:output] unless result[:success]
  end
end
