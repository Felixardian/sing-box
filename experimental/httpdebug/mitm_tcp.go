package httpdebug

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
)

// TCP has no application framing. Preserve server-first protocols, binary
// payloads and half-closes, while exposing each read chunk to stream scripts.
func (e *Engine) serveTCP(ctx context.Context, client, upstream net.Conn, metadata Metadata) error {
	protocol, scheme := "TCP", "tcp"
	if metadata.TLS != nil || metadata.Protocol == "tls" {
		protocol, scheme = "TLS/TCP", "tls"
	}
	metadata.RawTCP, metadata.StreamID = true, newStreamID()
	metadata.StreamURL = (&url.URL{Scheme: scheme, Host: net.JoinHostPort(metadata.Host, strconv.Itoa(int(metadata.Port)))}).String()
	stop := context.AfterFunc(ctx, func() { client.Close(); upstream.Close() })
	defer stop()
	writers := map[string]*streamWriter{"client": newStreamWriter(upstream), "server": newStreamWriter(client)}
	send := func(callCtx context.Context, direction string, data []byte, opcode int, injected bool) error {
		writer := writers[direction]
		if writer == nil {
			return errors.New("invalid TCP message direction")
		}
		n, err := writer.write(callCtx, data)
		if n > 0 {
			e.plaintextBytes.Add(int64(n))
		}
		return err
	}
	results := make(chan error, 2)
	copyStream := func(src net.Conn, direction string) {
		buffer := make([]byte, 32*1024)
		for {
			n, readErr := src.Read(buffer)
			if n > 0 {
				data := buffer[:n]
				messageMetadata := metadata
				messageMetadata.messageID = newStreamID()
				result, err := e.processStreamMessage(ctx, messageMetadata, "tcp", direction, 0, data)
				if err != nil && ctx.Err() == nil && !errors.Is(err, errScriptAbort) {
					writeLog("warn", "TCP message script failed; original bytes preserved: "+err.Error()+"; stream="+metadata.StreamID)
					result, err = streamResult{body: data}, nil
				}
				if err == nil && !result.drop {
					written, writeErr := writers[direction].write(ctx, result.body)
					err = writeErr
					if written > 0 {
						e.plaintextBytes.Add(int64(written))
					}
				}
				if err == nil {
					for _, injection := range result.inject {
						if err = send(ctx, injection.Direction, injection.Body, injection.Opcode, true); err != nil {
							break
						}
					}
				}
				if err != nil {
					results <- err
					return
				}
			}
			if readErr != nil {
				if readErr == io.EOF {
					readErr = writers[direction].closeWrite(ctx)
				}
				results <- readErr
				return
			}
		}
	}
	go copyStream(client, "client")
	go copyStream(upstream, "server")
	first := <-results
	if first != nil {
		client.Close()
		upstream.Close()
	}
	err := errors.Join(first, <-results)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		e.reportError(protocol + " stream for " + metadata.Host + ": " + err.Error())
	}
	return err
}
