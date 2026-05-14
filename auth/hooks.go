package auth

import "context"

type PreActionHook interface {
	Before(ctx context.Context, action string, payload any) error
}

type PostActionHook interface {
	After(ctx context.Context, action string, payload, result any, err error)
}

type HookRegistry struct {
	pre  []PreActionHook
	post []PostActionHook
}

func (r *HookRegistry) RegisterPre(h PreActionHook)  { r.pre = append(r.pre, h) }
func (r *HookRegistry) RegisterPost(h PostActionHook) { r.post = append(r.post, h) }

func (r *HookRegistry) RunPre(ctx context.Context, action string, payload any) error {
	for _, h := range r.pre {
		if err := h.Before(ctx, action, payload); err != nil {
			return err
		}
	}
	return nil
}

func (r *HookRegistry) RunPost(ctx context.Context, action string, payload, result any, err error) {
	for _, h := range r.post {
		h.After(ctx, action, payload, result, err)
	}
}
