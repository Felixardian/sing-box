package libbox

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/route/rule"
)

// UIRuleSetUpdateTask owns one update in the admitted service instance.
// Close cancels IO; Join also waits for parsing, cache writes and callbacks.
type UIRuleSetUpdateTask struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
	used   atomic.Bool
}

type uiRuleSetUpdateTasks struct {
	access sync.Mutex
	tasks  map[*UIRuleSetUpdateTask]struct{}
}

func (s *uiRuleSetUpdateTasks) start(update func(context.Context) error) *UIRuleSetUpdateTask {
	ctx, cancel := context.WithCancel(context.Background())
	task := &UIRuleSetUpdateTask{cancel: cancel, done: make(chan struct{})}
	s.access.Lock()
	if s.tasks == nil {
		s.tasks = make(map[*UIRuleSetUpdateTask]struct{})
	}
	s.tasks[task] = struct{}{}
	s.access.Unlock()
	go func() {
		task.err = update(ctx)
		if ctx.Err() != nil {
			task.err = ctx.Err()
		}
		cancel()
		close(task.done)
		s.access.Lock()
		delete(s.tasks, task)
		s.access.Unlock()
	}()
	return task
}

func (s *uiRuleSetUpdateTasks) close() {
	s.access.Lock()
	tasks := make([]*UIRuleSetUpdateTask, 0, len(s.tasks))
	for task := range s.tasks {
		tasks = append(tasks, task)
	}
	s.access.Unlock()
	for _, task := range tasks {
		task.Close()
	}
	for _, task := range tasks {
		task.Join()
	}
}

func (s *CommandServer) NewUIRuleSetUpdateTask(tag string) (*UIRuleSetUpdateTask, error) {
	if !uiCaptureLifecycle.TryRLock() {
		return nil, errors.New("local service is changing during rule set update")
	}
	defer uiCaptureLifecycle.RUnlock()
	instance := s.Instance()
	if instance == nil {
		return nil, errors.New("local service is not running")
	}
	ruleSet, found := instance.Box().Router().RuleSet(tag)
	if !found {
		return nil, errors.New("rule set no longer exists")
	}
	remote, ok := ruleSet.(*rule.RemoteRuleSet)
	if !ok {
		return nil, errors.New("only remote rule sets can be updated")
	}
	return s.uiRuleSetTasks.start(remote.Update), nil
}

func (t *UIRuleSetUpdateTask) Run() error {
	if !t.used.CompareAndSwap(false, true) {
		return errors.New("rule set update task has already been used")
	}
	<-t.done
	return t.err
}

func (t *UIRuleSetUpdateTask) Close() { t.cancel() }
func (t *UIRuleSetUpdateTask) Join()  { <-t.done }
