Gem::Specification.new do |spec|
  spec.name          = "qorkv"
  spec.version       = "1.7.0"
  spec.authors       = ["QorKV Contributors"]
  spec.summary       = "Zero-dependency Ruby 3.x RESP2/3 client for QorKV (Core Key-Value Engine)."
  spec.homepage      = "https://qorkv.com"
  spec.license       = "Apache-2.0"
  spec.required_ruby_version = ">= 3.0"
  spec.files         = Dir["lib/**/*.rb"]
  spec.require_paths = ["lib"]
end
