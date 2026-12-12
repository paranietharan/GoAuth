package worker

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"GoAuth/internal/notification/email"
)

type JobQueue struct {
	jobs   chan email.EmailJob
	logger *slog.Logger
}

func NewJobQueue(capacity int, logger *slog.Logger) *JobQueue {
	if logger == nil {
		logger = slog.Default()
	}
	return &JobQueue{
		jobs:   make(chan email.EmailJob, capacity),
		logger: logger,
	}
}

func (q *JobQueue) Push(job email.EmailJob) {
	select {
	case q.jobs <- job:
	default:
		q.logger.Warn("email job queue full, dropping job",
			slog.String("to", job.To),
			slog.String("subject", job.Subject),
		)
	}
}

type EmailWorker struct {
	provider email.Provider
	jobQueue *JobQueue
	logger   *slog.Logger
}

func NewEmailWorker(provider email.Provider, jobQueue *JobQueue, logger *slog.Logger) *EmailWorker {
	if logger == nil {
		logger = slog.Default()
	}
	return &EmailWorker{
		provider: provider,
		jobQueue: jobQueue,
		logger:   logger,
	}
}

func (w *EmailWorker) Start(ctx context.Context, numWorkers int, wg *sync.WaitGroup) {
	for i := 0; i < numWorkers; i++ {
		if wg != nil {
			wg.Add(1)
		}
		go func(id int) {
			if wg != nil {
				defer wg.Done()
			}
			w.run(ctx, id)
		}(i)
	}
	w.logger.Info("email workers started", slog.Int("count", numWorkers))
}

func (w *EmailWorker) run(ctx context.Context, id int) {
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case job := <-w.jobQueue.jobs:
					w.processJob(job, id)
				default:
					return
				}
			}
		case job := <-w.jobQueue.jobs:
			w.processJob(job, id)
		}
	}
}

func (w *EmailWorker) processJob(job email.EmailJob, workerID int) {
	if err := w.provider.Send(job.To, job.Subject, job.Body); err != nil {
		w.logger.Error("failed to send email",
			slog.Int("worker_id", workerID),
			slog.String("to", job.To),
			slog.Any("error", err),
		)
		return
	}
	w.logger.Info("email sent", slog.Int("worker_id", workerID), slog.String("to", job.To))
}

func StartPeriodic(ctx context.Context, interval time.Duration, wg *sync.WaitGroup, fn func(context.Context)) {
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				fn(ctx)
			}
		}
	}()
}
