package limiter

import (
	"context"
	"errors"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/time/rate"
)

type Writer struct {
	writer  buf.Writer
	limiter *rate.Limiter
	ctx     context.Context
}

func (l *Limiter) RateWriter(ctx context.Context, writer buf.Writer, bucket *rate.Limiter) buf.Writer {
	return &Writer{writer, bucket, ctx}
}
func (w *Writer) Close() error { return common.Close(w.writer) }

// WaitN rejects requests larger than Burst; don't silently pass oversized buffers.
func throttle(ctx context.Context, b *rate.Limiter, n int) error {
	for n > 0 {
		step := min(n, b.Burst())
		if step <= 0 {
			return errors.New("invalid limiter burst")
		}
		if err := b.WaitN(ctx, step); err != nil {
			return err
		}
		n -= step
	}
	return nil
}
func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if err := throttle(w.ctx, w.limiter, int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	return w.writer.WriteMultiBuffer(mb)
}

type reader struct {
	ctx context.Context
	r   buf.Reader
	b   *rate.Limiter
}

func RateReader(ctx context.Context, r buf.Reader, b *rate.Limiter) buf.Reader {
	return &reader{ctx, r, b}
}
func (r *reader) Interrupt() { common.Interrupt(r.r) }
func (r *reader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.r.ReadMultiBuffer()
	if e := throttle(r.ctx, r.b, int(mb.Len())); e != nil {
		buf.ReleaseMulti(mb)
		return nil, e
	}
	return mb, err
}
