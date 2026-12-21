package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/alerts"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Global setting keys. The settings key-value table holds them, so they need
// no table of their own.
const (
	// settingNotifyEnabled is the main switch for notifications. It is on by
	// default. It is a one-click stop for maintenance, not the condition that
	// turns the feature on. The real condition is "a channel exists".
	settingNotifyEnabled = "notify_enabled"
	// settingNotifyPublicBaseURL is the external address for the links back to
	// a finding (for example https://lantern.example.com). When it is empty,
	// messages have no link button. The project has no other setting for an
	// external address, so this file adds one.
	settingNotifyPublicBaseURL = "notify_public_base_url"
	// settingNotifyDigestMinutes is the interval of the digest mode, in
	// minutes.
	settingNotifyDigestMinutes = "notify_digest_interval_min"
)

const (
	// notifyTick is the poll interval of the delivery engine. 3 seconds is the
	// upper limit of the real-time behaviour of the engine. It is also the main
	// delay between "the finding is in the database" and "the message is in
	// the IM".
	notifyTick = 3 * time.Second
	// notifyLease is the lease time of claimed deliveries. It must be much
	// longer than the worst time of one delivery (the HTTP client timeout of
	// the alerts package is 15 seconds). Else two dispatchers can deliver the
	// same row at the same time.
	notifyLease = 3 * time.Minute
	// notifyFanOutPerTick is the maximum of events that one round fans out.
	// So when a user turns on a channel the first time, the full history does
	// not turn into delivery jobs at once.
	notifyFanOutPerTick = 200
	// notifyDefaultDigestMinutes is the default digest interval.
	notifyDefaultDigestMinutes = 30
	// notifyUnlimitedBurstPerTick is the maximum of deliveries in one round
	// for a channel without a rate limit. With it, "an unlimited channel and a
	// scan with thousands of findings" cannot block one loop for a long time.
	notifyUnlimitedBurstPerTick = 50
	// notifyMaxSendsPerChannelPerTick is the maximum of messages for each
	// channel in one round.
	//
	// The **lease time** sets this cap. A claim puts a lease on the rows
	// (notifyLease = 3 minutes). If one round sends too many rows one after
	// the other, the worst time can be longer than the lease. Then the lease
	// ends before the last rows go out. In one process this has no effect,
	// because Run is one goroutine and ticks do not overlap. But when **two
	// processes share the same database**, the peer claims the rows with an
	// old lease again and sends them again. It also adds 1 to attempts two
	// times and marks the rows as failed while the first process still sends.
	//
	// The value: a 3-minute lease / a 30-second send timeout = 6. That uses
	// the lease **exactly**, with no margin, so it is not a possible value. 5
	// gives a worst time of 150 seconds and a margin of 30 seconds.
	// TestNotifyTickBudgetFitsWithinLease pins this relation. A change of
	// notifyLease, notifySendTimeout, or this value makes that test fail.
	notifyMaxSendsPerChannelPerTick = 5
	// notifySendTimeout is the timeout of one delivery. It also sets the value
	// of the constant above: their product must not be more than notifyLease,
	// see TestNotifyTickBudgetFitsWithinLease.
	notifySendTimeout = 30 * time.Second
)

// notifyBackoff gives the wait times before a retry, with the number of
// attempts as the index. The 3 tries (with the first) match
// db.MaxNotifyAttempts. A change of one needs a change of the other.
func notifyBackoff() []time.Duration {
	return []time.Duration{
		time.Second,
		5 * time.Second,
		30 * time.Second,
	}
}

// Notifier is the delivery engine for finding notifications.
//
// It runs next to Scheduler in its own goroutine (see server.New). It does
// not use the tick of Scheduler on purpose. Notifications must arrive in 3
// seconds, and triggers have a different rhythm. Their failures are also
// independent: a stuck message must not stop the agent triggers.
type Notifier struct {
	s  *Server
	pg *db.DB

	// mu guards buckets. There are few channels and they seldom compete, so
	// one mutex is enough. A more complex structure gives no advantage.
	mu      sync.Mutex
	buckets map[int64]*notifyBucket
}

// notifyBucket is the token bucket of one channel.
//
// A window that counts for one minute and then resets has bad edge effects,
// so the notifier uses a token bucket. With a window, 20 messages at the end
// of a window and 20 more at once after it are 40 in one second. The
// platform then limits them. A token bucket fills at a constant rate, so it
// prevents such bursts.
type notifyBucket struct {
	tokens   float64
	lastFill time.Time
}

func newNotifier(s *Server) *Notifier {
	return &Notifier{s: s, pg: s.m.pg, buckets: map[int64]*notifyBucket{}}
}

// Run loops until ctx ends. server.New starts it one time.
func (n *Notifier) Run(ctx context.Context) {
	if n.pg == nil {
		return
	}
	t := time.NewTicker(notifyTick)
	defer t.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.step(ctx)
		}
	}
}

// step runs one round. It fans out new events first, then delivers the jobs
// that are due.
//
// A failure of a step goes to the log only and never stops the loop. A fault
// of the alert system must not become a problem of the process. Each
// tick is independent, so the next round tries again.
func (n *Notifier) step(ctx context.Context) {
	if !n.enabled() {
		return
	}
	if _, _, err := n.pg.FanOutPendingEvents(ctx, notifyFanOutPerTick); err != nil {
		log.Printf("[notify] failed to fan out events: %v", err)
		return
	}
	channels, err := n.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[notify] failed to load channels: %v", err)
		return
	}
	baseURL := n.publicBaseURL()
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		// The token bucket counts **messages** (HTTP requests), not
		// findings. In the realtime mode they are the same (one finding, one
		// message). In the digest mode, one message holds a batch of
		// findings, so it uses one token.
		//
		// Both modes take tokens first and then claim in that limit. The order
		// must not change. Else deliveries that the rate limit stops already
		// use a retry.
		now := time.Now()
		if ch.Mode == db.NotifyModeDigest {
			tokens, claimLimit := digestTickPlan()
			if n.takeTokens(ch.ID, ch.RatePerMin, tokens, now) <= 0 {
				continue
			}
			n.stepDigest(ctx, ch, claimLimit, baseURL)
			continue
		}
		allow := n.takeTokens(ch.ID, ch.RatePerMin, notifyMaxSendsPerChannelPerTick, now)
		if allow <= 0 {
			continue
		}
		n.stepRealtime(ctx, ch, allow, baseURL)
	}
}

// digestTickPlan gives the token use and the maximum batch size of a digest
// channel for this round.
//
// The two values have **two different units**. That is why they have their
// own function:
//
//   - tokens counts messages. One HTTP request sends a batch of findings as
//     one message, so the value is always 1. Thus rate_per_min also applies
//     to digest (a maximum of that many digest messages each minute).
//   - claimLimit is the maximum of findings in this batch. Only memory limits
//     it. It has no relation to the request budget.
//
// Before, the round request budget (notifyMaxSendsPerChannelPerTick, from the
// lease) was also the batch size, so that rate_per_min applied to digest. A
// channel with rate_per_min=20 then got only 1 token in a 3-second tick. So
// each digest message had only 1 finding. Digest became "realtime
// notifications with digest text". Readers got a stream of "New findings in
// the last 30 minutes: 1", and db.MaxDigestBatchSize was never reachable.
//
// End-to-end tests seldom show this fault. The tests give stepDigest a
// sufficiently large limit by hand and skip the token step. So the choice
// stays here, and TestDigestTickPlanDecouplesBatchSizeFromSendBudget pins it.
func digestTickPlan() (tokens, claimLimit int) {
	return 1, db.MaxDigestBatchSize
}

// failDeliveries marks deliveries as failed. A failed write goes to the log.
func (n *Notifier) failDeliveries(ctx context.Context, ids []int64, reason string) {
	if err := n.pg.FailDeliveries(ctx, ids, reason); err != nil {
		log.Printf("[notify] failed to mark deliveries as failed ids=%v: %v", ids, err)
	}
}

// stepRealtime claims and delivers the realtime jobs of a channel, one
// message for each finding.
func (n *Notifier) stepRealtime(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	deliveries, err := n.pg.ClaimRealtimeDeliveries(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] failed to claim realtime deliveries channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		n.failDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("channel type %q is not registered", ch.Kind))
		return
	}
	for _, dl := range deliveries {
		msg, err := n.renderSingle(ctx, dl, baseURL)
		if err != nil {
			// A render failure is a problem of the local data. A retry does
			// not make it better.
			n.failDeliveries(ctx, []int64{dl.ID}, err.Error())
			continue
		}
		n.send(ctx, channel, cfg, msg, []*db.NotificationDelivery{dl})
	}
}

// stepDigest puts the pending deliveries of a channel into one message. It
// sends the message when the batch is due.
func (n *Notifier) stepDigest(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	window := n.digestInterval()
	due, err := n.pg.DigestBatchDue(ctx, ch.ID, window)
	if err != nil {
		log.Printf("[notify] failed to check digest batch channel=%d: %v", ch.ID, err)
		return
	}
	if !due {
		return
	}
	deliveries, err := n.pg.ClaimDigestBatch(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] failed to claim digest batch channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		n.failDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("channel type %q is not registered", ch.Kind))
		return
	}
	msg, included, err := n.renderBatch(ctx, deliveries, baseURL, int(window.Minutes()))
	if err != nil {
		n.failDeliveries(ctx, deliveryIDs(deliveries), err.Error())
		return
	}
	// The function must explicitly fail deliveries with a broken snapshot that
	// are not in the message. Else they are not in included, not in the
	// message, and not in the failed list. After a good send, the later bulk
	// mark skips them. Then they stay in the send state, and each end of the lease
	// claims them again.
	if skipped := excludeDeliveries(deliveries, included); len(skipped) > 0 {
		reason := "event snapshot cannot be parsed; this finding cannot be rendered into a message"
		if fErr := n.pg.FailDeliveries(ctx, deliveryIDs(skipped), reason); fErr != nil {
			log.Printf("[notify] failed to mark broken-snapshot deliveries as failed channel=%s ids=%v: %v", ch.Kind, deliveryIDs(skipped), fErr)
		}
		log.Printf("[notify] skipped %d deliveries with unparseable snapshots channel=%d", len(skipped), ch.ID)
	}
	// Give send only the deliveries in the message. included[i] matches
	// msg.Items[i] exactly. send needs this match to apply "the channel
	// reports that the first K fit" to the correct delivery rows.
	n.send(ctx, channel, cfg, msg, included)
}

// send delivers a message and sets the state of its deliveries from the
// result.
//
// One batch of deliveries (in the digest mode possibly many) shares one send
// result. Either the channel gets all of them, or the full batch goes to a
// retry. There
// is no retry of one item. A digest message is one message, and a new send of
// a part of it breaks the batch.
//
// The only exception is a **split because of the length limit of the
// channel**. The channel reports that only the first K fit. So the items
// from K+1 on must wait for the next batch, and they must not get the sent
// mark. Else the cut findings are not in the message and not in the failed
// list, and the system loses them.
func (n *Notifier) send(ctx context.Context, channel alerts.Channel, cfg map[string]any, msg alerts.Message, deliveries []*db.NotificationDelivery) {
	assert.That(len(deliveries) > 0, "send needs at least one delivery")
	// Limit one delivery, so that one stuck channel cannot stop the other
	// channels in this round.
	sendCtx, cancel := context.WithTimeout(ctx, notifySendTimeout)
	defer cancel()
	delivered, err := channel.Send(sendCtx, cfg, msg)
	if err == nil && delivered > 0 {
		n.markDelivered(ctx, channel, deliveries, delivered)
		return
	}
	if err == nil {
		// The channel gave no error and no delivered count. Treat that as a
		// failure (with backoff). Else the notifier claims this delivery again
		// and again and never marks it.
		err = fmt.Errorf("channel did not report a delivered count (delivered=%d)", delivered)
	}
	n.handleSendFailure(ctx, channel, deliveries, err)
}

// markDelivered marks the first delivered deliveries as sent. It puts the
// rest back in the queue for the next tick.
func (n *Notifier) markDelivered(ctx context.Context, channel alerts.Channel, deliveries []*db.NotificationDelivery, delivered int) {
	if delivered > len(deliveries) {
		// The channel count cannot be more than the number of deliveries. If it
		// is, the render layer counted incorrectly. Mark all as delivered and
		// log the problem. That is better than bad records.
		log.Printf("[notify] channel reported %d delivered, more than the %d deliveries channel=%s; treating all as delivered",
			delivered, len(deliveries), channel.Kind())
		delivered = len(deliveries)
	}
	sent, rest := deliveries[:delivered], deliveries[delivered:]
	if err := n.pg.MarkDeliveriesSent(ctx, deliveryIDs(sent)); err != nil {
		log.Printf("[notify] failed to mark deliveries as sent channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(sent), err)
	}
	if len(rest) == 0 {
		return
	}
	// This message reached the length limit of the channel. The rest go back
	// to the queue and continue on the next tick. The function uses
	// DeferDeliveries and not RescheduleDeliveries: this is not a failure and
	// must not use the retry budget. The claim already added 1, and
	// DeferDeliveries removes it again.
	if err := n.pg.DeferDeliveries(ctx, deliveryIDs(rest),
		fmt.Sprintf("this message reached the channel length limit; only the first %d were delivered, the rest are left for the next batch", delivered)); err != nil {
		log.Printf("[notify] failed to queue segmented continuation channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(rest), err)
	}
}

// handleSendFailure sets the state of each delivery after a failed send.
//
// The decision is **for each item**, not from the maximum try count of
// the batch. Before, the code was `if maxAttempts(deliveries) >=
// MaxNotifyAttempts` and it failed the full batch. But the items of a batch
// have different try counts. An old delivery with 2 retries (attempts=2)
// then made the new deliveries of the same batch (attempts=1) fail too. New
// findings failed for good without one retry. That is the opposite of the intent:
// "old rows must not pull new rows down".
func (n *Notifier) handleSendFailure(ctx context.Context, channel alerts.Channel, deliveries []*db.NotificationDelivery, err error) {
	permanent := alerts.IsPermanent(err)
	backoff := notifyBackoff()
	var failIDs, exhaustedIDs []int64
	byDelay := map[time.Duration][]int64{}
	for _, dl := range deliveries {
		switch {
		case permanent:
			failIDs = append(failIDs, dl.ID)
		case dl.Attempts >= db.MaxNotifyAttempts:
			exhaustedIDs = append(exhaustedIDs, dl.ID)
		default:
			delay := backoff[min(dl.Attempts, len(backoff)-1)]
			byDelay[delay] = append(byDelay[delay], dl.ID)
		}
	}

	if len(failIDs) > 0 {
		if fErr := n.pg.FailDeliveries(ctx, failIDs, err.Error()); fErr != nil {
			log.Printf("[notify] error marking deliveries as failed channel=%s ids=%v: %v", channel.Kind(), failIDs, fErr)
		}
	}
	if len(exhaustedIDs) > 0 {
		reason := fmt.Sprintf("still failing after %d attempts: %s", db.MaxNotifyAttempts, err)
		if fErr := n.pg.FailDeliveries(ctx, exhaustedIDs, reason); fErr != nil {
			log.Printf("[notify] error marking deliveries as failed channel=%s ids=%v: %v", channel.Kind(), exhaustedIDs, fErr)
		}
	}
	// Reschedule in groups by delay. There are only 3 backoff steps, so there
	// are few groups. One UPDATE for each item is not necessary (a batch of
	// 500 items then needs 500 round trips).
	for delay, group := range byDelay {
		if rErr := n.pg.RescheduleDeliveries(ctx, group, delay, err.Error()); rErr != nil {
			log.Printf("[notify] failed to reschedule deliveries channel=%s ids=%v: %v", channel.Kind(), group, rErr)
		}
	}
	if len(failIDs)+len(exhaustedIDs) > 0 {
		log.Printf("[notify] delivery failed channel=%d kind=%s permanent=%d exhausted=%d retrying=%d: %s",
			deliveries[0].ChannelID, channel.Kind(), len(failIDs), len(exhaustedIDs), len(byDelay), err)
	}
}

// excludeDeliveries gives the entries of all that are not in keep (it
// compares pointers). It finds the deliveries that "are not in the message".
// The caller must handle them explicitly, so they do not stay in an unknown
// state.
func excludeDeliveries(all, keep []*db.NotificationDelivery) []*db.NotificationDelivery {
	inKeep := make(map[*db.NotificationDelivery]bool, len(keep))
	for _, dl := range keep {
		inKeep[dl] = true
	}
	var out []*db.NotificationDelivery
	for _, dl := range all {
		if !inKeep[dl] {
			out = append(out, dl)
		}
	}
	return out
}

// adapt gets the channel code and reads its config. ok=false means that the
// type is not registered. The caller must then fail the delivery and not try
// it again and again.
func (n *Notifier) adapt(ch *db.NotificationChannel) (alerts.Channel, map[string]any, bool) {
	channel, ok := alerts.Get(ch.Kind)
	if !ok {
		return nil, nil, false
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		// When the config does not parse, give an empty map. The check of the
		// channel then reports the field that it needs. That
		// error helps the user more than a JSON parse error.
		if err := json.Unmarshal(ch.Config, &cfg); err != nil {
			log.Printf("[notify] parse the config of channel=%d: %v", ch.ID, err)
			cfg = nil
		}
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return channel, cfg, true
}

// renderSingle makes the message of one finding.
func (n *Notifier) renderSingle(ctx context.Context, dl *db.NotificationDelivery, baseURL string) (alerts.Message, error) {
	snap, err := parseSnapshot(dl)
	if err != nil {
		return alerts.Message{}, err
	}
	item, err := n.itemFor(ctx, snap, baseURL)
	if err != nil {
		return alerts.Message{}, err
	}
	return alerts.Message{Items: []alerts.Item{item}, HomeURL: baseURL}, nil
}

// renderBatch makes a digest message. It parses each snapshot alone. A broken
// snapshot skips only its item and does not stop the full digest.
//
// The returned included matches msg.Items **exactly, one to one** (delivery
// i ↔ item i). This match is a hard rule. The caller uses "the channel
// reports that the first K fit" to mark the first K deliveries as sent. If
// this function skipped a broken snapshot but kept its delivery in included,
// the indexes move. Then broken entries get the sent mark, and good entries
// stay unsent. The caller marks the broken ones as failed, see stepDigest.
func (n *Notifier) renderBatch(ctx context.Context, deliveries []*db.NotificationDelivery, baseURL string, windowMinutes int) (alerts.Message, []*db.NotificationDelivery, error) {
	items := make([]alerts.Item, 0, len(deliveries))
	included := make([]*db.NotificationDelivery, 0, len(deliveries))
	for _, dl := range deliveries {
		snap, err := parseSnapshot(dl)
		if err != nil {
			// A broken snapshot goes into neither the message nor included.
			// The caller handles it: it marks it failed explicitly, so it does
			// not get the "sent" mark.
			log.Printf("[notify] skipping unparseable snapshot in digest batch delivery=%d: %v", dl.ID, err)
			continue
		}
		item, err := n.itemFor(ctx, snap, baseURL)
		if err != nil {
			return alerts.Message{}, nil, err
		}
		items = append(items, item)
		included = append(included, dl)
	}
	if len(items) == 0 {
		return alerts.Message{}, nil, fmt.Errorf("none of the %d deliveries in the digest batch could be parsed", len(deliveries))
	}
	return alerts.Message{
		Items:         items,
		Batch:         true,
		WindowMinutes: windowMinutes,
		HomeURL:       baseURL,
	}, included, nil
}

// itemFor makes an item to send from an event snapshot. It also gets the
// asset names and the link back to the detail page.
func (n *Notifier) itemFor(ctx context.Context, snap alerts.Snapshot, baseURL string) (alerts.Item, error) {
	assets, err := n.pg.NotificationAssetNames(ctx, snap.AssetIDs)
	if err != nil {
		// A failure to get asset names must not stop the message. A name that
		// is not there is much less serious than a lost message: the
		// message has one asset line less.
		log.Printf("[notify] failed to resolve asset names finding=%d: %v", snap.FindingID, err)
	}
	item := alerts.Item{
		FindingID:  snap.FindingID,
		Name:       snap.Name,
		VulnClass:  snap.VulnClass,
		Severity:   snap.Severity,
		Summary:    snap.Summary,
		Assets:     assets,
		FromStatus: snap.FromStatus,
		ToStatus:   snap.ToStatus,
	}
	if baseURL != "" {
		// For the route of the detail page, see
		// web/src/app/(main)/function/findings/detail/page.tsx. It reads the
		// finding id from the query parameter id.
		item.DetailURL = fmt.Sprintf("%s/function/findings/detail?id=%d", baseURL, snap.FindingID)
	}
	return item, nil
}

// takeTokens takes **a maximum of want** tokens from the token bucket of the
// channel and gives the number that it took.
//
// One token = one message (one HTTP request). In the realtime mode the
// caller gives the number that it wants. In the digest mode one message
// sends a full batch of findings, so the caller gives 1.
//
// The bucket size is the limit of the channel for each minute, and it fills
// at a constant rate. ratePerMin<=0 means no rate limit. Then the function
// gives a finite but sufficiently large value, so a large backlog does not
// stop one loop.
//
// The want cap is necessary. Without it the only choice is to empty the full
// bucket. But the caller has its own cap for each round, so it cannot use the
// extra tokens, and they go away before the next fill. Then the stored burst
// capacity is never reachable, and the bucket pays also when "this round has
// no pending delivery".
func (n *Notifier) takeTokens(channelID int64, ratePerMin, want int, now time.Time) int {
	if want <= 0 {
		return 0
	}
	if ratePerMin <= 0 {
		return min(want, notifyUnlimitedBurstPerTick)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.buckets[channelID]
	if b == nil {
		b = &notifyBucket{tokens: float64(ratePerMin), lastFill: now}
		n.buckets[channelID] = b
	}
	// Fill by the real time since the last fill, at a rate of ratePerMin/60
	// each second.
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens = minF(float64(ratePerMin), b.tokens+elapsed*float64(ratePerMin)/60)
		b.lastFill = now
	}
	// Add a small epsilon before the cut to an integer. The token count adds
	// up as a float, and two fills of 0.5 can give 0.9999999999.
	// A plain int() cuts that to 0: a full bucket in theory gives no token.
	// 1e-9 is much smaller than one token, so it does not hide a real lack.
	take := min(int(b.tokens+1e-9), want)
	if take <= 0 {
		return 0
	}
	b.tokens -= float64(take)
	return take
}

// enabled reads the main switch.
func (n *Notifier) enabled() bool {
	return n.pg.GetBool(settingNotifyEnabled, true)
}

// publicBaseURL gives the external address for links back, without slashes
// at the end.
func (n *Notifier) publicBaseURL() string {
	v, ok, err := n.pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil || !ok {
		return ""
	}
	return trimTrailingSlash(v)
}

// digestInterval gives the digest interval. It uses the default when the
// value is not valid or not set.
func (n *Notifier) digestInterval() time.Duration {
	v, ok, err := n.pg.GetSetting(settingNotifyDigestMinutes)
	if err != nil || !ok {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	m := 0
	if _, err := fmt.Sscanf(v, "%d", &m); err != nil || m <= 0 {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	return time.Duration(m) * time.Minute
}

// parseSnapshot reads the snapshot of the event of a delivery.
func parseSnapshot(dl *db.NotificationDelivery) (alerts.Snapshot, error) {
	var snap alerts.Snapshot
	if len(dl.Snapshot) == 0 {
		return snap, fmt.Errorf("event snapshot of delivery %d is empty", dl.ID)
	}
	if err := json.Unmarshal(dl.Snapshot, &snap); err != nil {
		return snap, fmt.Errorf("failed to parse event snapshot of delivery %d: %w", dl.ID, err)
	}
	if snap.Kind == "" {
		// The event row is the source of truth for the event kind. An older
		// version can have written the copy in the snapshot.
		snap.Kind = dl.EventKind
	}
	return snap, nil
}

func deliveryIDs(deliveries []*db.NotificationDelivery) []int64 {
	out := make([]int64, 0, len(deliveries))
	for _, dl := range deliveries {
		out = append(out, dl.ID)
	}
	return out
}

func trimTrailingSlash(s string) string {
	return strings.TrimRight(s, "/")
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
