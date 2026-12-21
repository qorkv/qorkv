# frozen_string_literal: true

require "socket"
require "openssl"

module QorKV
  class Error < StandardError; end

  # Zero-dependency Ruby 3.x RESP2/3 client for QorKV (Core Key-Value Engine).
  class Client
    def initialize(host: "127.0.0.1", port: 6381, tls: false, token: nil)
      raw = TCPSocket.new(host, port)
      raw.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

      if tls
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
        ssl = OpenSSL::SSL::SSLSocket.new(raw, ctx)
        ssl.hostname = host
        ssl.sync_close = true
        ssl.connect
        @sock = ssl
      else
        @sock = raw
      end

      auth(token) if token && !token.empty?
    end

    def auth(token)
      command("AUTH", token)
    end

    def hello(proto = 3)
      command("HELLO", proto.to_s)
    end

    def get(key)
      command("GET", key)
    end

    def set(key, value, ttl: nil)
      if ttl && ttl.to_i > 0
        command("SET", key, value.to_s, "EX", ttl.to_i.to_s) == "OK"
      else
        command("SET", key, value.to_s) == "OK"
      end
    end

    def del(*keys)
      return 0 if keys.empty?
      command("DEL", *keys).to_i
    end

    def query(sql)
      command("QOR.SQL", sql)
    end

    def vec_search(index, vector, top_k: 5)
      command("VEC.SEARCH", index, vector.join(","), top_k.to_s)
    end

    def queue_push(queue, payload, delay: 0)
      command("QOR.QUEUE.PUSH", queue, payload.to_s, delay.to_i.to_s)
    end

    def command(*args)
      wire = +"*#{args.length}\r\n"
      args.each do |arg|
        s = arg.to_s
        wire << "$#{s.bytesize}\r\n#{s}\r\n"
      end
      @sock.write(wire)
      @sock.flush
      read_resp
    end

    def close
      @sock.close unless @sock.closed?
    end

    private

    def read_resp
      prefix = @sock.read(1)
      raise EOFError, "QorKV connection closed" if prefix.nil?

      case prefix
      when "+"
        read_line
      when "-"
        raise Error, read_line
      when ":"
        read_line.to_i
      when "$"
        len = read_line.to_i
        return nil if len < 0
        data = @sock.read(len)
        @sock.read(2) # CRLF
        data
      when "*"
        count = read_line.to_i
        return nil if count < 0
        arr = []
        first_err = nil
        count.times do
          begin
            arr << read_resp
          rescue Error => e
            first_err ||= e
            arr << nil
          end
        end
        raise first_err if first_err
        arr
      when "%"
        pairs = read_line.to_i
        return nil if pairs < 0
        hash = {}
        pairs.times do
          k = read_resp
          v = read_resp
          hash[k] = v
        end
        hash
      when "_"
        read_line
        nil
      else
        raise Error, "Unexpected RESP prefix: #{prefix.inspect}"
      end
    end

    def read_line
      line = @sock.gets("\r\n")
      raise EOFError, "Unexpected EOF reading line" if line.nil?
      line.chomp("\r\n")
    end
  end
end
