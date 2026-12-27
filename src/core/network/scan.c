/**
 * @file    scan.c
 * @brief   Batch-based port scanner with parallel workers.
 *
 * Ports are scanned in batches, small enough to give every thread of --speedup one
 * (BATCH_PORTS at most). min(speedup, ports) workers each own a pcap handle and
 * claim batches from a shared counter until none is left
 * (with speedup 0, the main thread is the only worker). All workers see every
 * reply; each keeps only those matching its own probes.
 */

#include "ft_nmap.h"

/* --- private API --- */

/*
 * Shared by every worker of one target. The mutex guards nextBatch and the
 * progress dots.
 * Not the socket (each sendto() is one system call) and not results (each
 * batch writes only its own rows). It lives on scanTarget()'s stack: safe
 * because scanTarget() joins every thread before returning.
 */
typedef struct {
	int skt;
	int srcPortBase; /* probes leave from srcPortBase + scan type */
	const Options* options;
	const Target* target;
	PortResult* results;
	int batchPorts;
	int nextBatch;
	pthread_mutex_t lock;
	int udpClosed; /* UDP probes answered by an ICMP error, all workers together; the lock guards it too */
} ScanJob;

/*
 * Ports [first, first + count) x selected scans -> probes. Returns how many.
 * Order: every selected scan of one port, then the next port. scanBatch()
 * relies on it to find a probe's row: first + i / perPort.
 */
static int buildBatch(const ScanJob* job, int first, int count, Probe* probes)
{
	int n = 0;

	for(int p = first; p < first + count; p++) {
		for(int s = 0; s < SCAN_COUNT; s++) {
			if(!job->options->scans[s]) {
				continue;
			}
			probes[n++] = (Probe) {
				.scan = s,
				.src = job->target->source,
				.dst = job->target->addr,
				.srcPort = job->srcPortBase + s,
				.dstPort = job->options->ports[p],
				.ttl = job->options->ttl,
			};
		}
	}
	return n;
}

/**
 * @brief   Send the probes of a batch that have no reply yet.
 *
 * @param   udpOnly  Leave the silent TCP probes alone.
 * @param   sent     Out: set to true for each probe that left; never set back to false.
 * @return  The number of probes that needed sending.
 */
static int sendUnanswered(const ScanJob* job, const Probe* probes, const Reply* replies, bool* sent, int n,
	bool udpOnly)
{
	int silent = 0;

	for(int i = 0; i < n; i++) {
		if(replies[i].received || (udpOnly && probes[i].scan != SCAN_UDP)) {
			continue;
		}
		silent++;
		if(sendProbe(job->skt, &probes[i]) == 0) {
			sent[i] = true;
		}
	}
	return silent;
}

/**
 * @brief   Add this worker's new ICMP answers to the total of the whole scan.
 *
 * @param   counted  In/out: how many answers of this batch are already in the total.
 * @return  The total, all workers together.
 */
static int countUdpClosed(ScanJob* job, const Probe* probes, const Reply* replies, int n, int* counted)
{
	int closed = 0;
	int total;

	for(int i = 0; i < n; i++) {
		closed += (probes[i].scan == SCAN_UDP && replies[i].received && replies[i].protocol == IPPROTO_ICMP);
	}
	pthread_mutex_lock(&job->lock);
	job->udpClosed += closed - *counted;
	total = job->udpClosed;
	pthread_mutex_unlock(&job->lock);
	*counted = closed;
	return total;
}

/**
 * @brief   Ask the silent UDP ports again, at the pace of the target's ICMP errors.
 *
 *          A host that answers closed UDP ports with ICMP limits those errors (Linux: about
 *          6 at once, then 1 per second), so silence means nothing until it had time to
 *          answer. A host that never sent one is filtering: no retry, no time lost.
 *          Only for scans of UDP_RETRY_PORTS ports or fewer: a big one would take minutes.
 *
 * @return  0, or -1 if the capture failed.
 */
static int retryUdp(ScanJob* job, pcap_t* capture, const Probe* probes, Reply* replies, bool* sent, int n)
{
	int counted = 0;
	int seen = 0;
	int dry = 0;

	if(job->options->portCount > UDP_RETRY_PORTS) {
		return 0;
	}
	while(true) {
		int total = countUdpClosed(job, probes, replies, n, &counted);

		dry = (total > seen ? 0 : dry + 1);
		seen = total;
		if(total == 0 || dry >= UDP_RETRY_DRY || sendUnanswered(job, probes, replies, sent, n, true) == 0) {
			return 0;
		}
		if(waitForReplies(capture, probes, replies, n, nowMs() + UDP_RETRY_PERIOD) < 0) {
			return -1;
		}
	}
}

/**
 * @brief   Send every probe of one batch, wait once for all their replies, store the verdicts.
 *
 *          Probes go out on the shared raw socket without a lock: each sendto() is one
 *          system call that hands one whole packet to the kernel. The timeout is split into
 *          SEND_ATTEMPTS parts, and each part starts by sending the silent probes again: one
 *          lost packet does not decide a verdict, and a silent port still costs one timeout.
 *          The wait ends early when every probe is answered. A probe that could not be sent,
 *          or a batch whose capture failed, is marked STATE_UNKNOWN: we never really asked,
 *          so calling the silence "Filtered" would be a lie.
 *
 * @param   job      The shared scan job (options, target, results table).
 * @param   capture  This worker's pcap handle, already open BEFORE the first send.
 * @param   first    Index in options->ports of the batch's first port.
 * @param   count    Number of ports in the batch (job->batchPorts, fewer for the last one).
 * @return  Nothing.
 */
static void scanBatch(ScanJob* job, pcap_t* capture, int first, int count)
{
	Probe probes[BATCH_PORTS * SCAN_COUNT];
	Reply replies[BATCH_PORTS * SCAN_COUNT] = { 0 };
	bool sent[BATCH_PORTS * SCAN_COUNT] = { false };
	int n = buildBatch(job, first, count, probes);
	int perPort = n / count;
	int timeout = job->options->timeout;
	int waiting = n;
	bool captured;

	for(int i = 0; i < SEND_ATTEMPTS && waiting > 0; i++) {
		int wait = timeout * (i + 1) / SEND_ATTEMPTS - timeout * i / SEND_ATTEMPTS;

		sendUnanswered(job, probes, replies, sent, n, false);
		waiting = waitForReplies(capture, probes, replies, n, nowMs() + (uint64_t)wait);
	}

	captured = (waiting >= 0 && retryUdp(job, capture, probes, replies, sent, n) == 0);
	for(int i = 0; i < n; i++) {
		PortResult* result = &job->results[first + i / perPort];

		if(!captured || !sent[i]) {
			result->states[probes[i].scan] = STATE_UNKNOWN;
			continue;
		}

		result->states[probes[i].scan] = classify(probes[i].scan, &replies[i]);
		if(replies[i].received && replies[i].protocol != IPPROTO_ICMP) {
			result->ttl = replies[i].ttl;
		}
	}
}

/**
 * @brief   Claim the next batch of ports, if any is left.
 *
 *          Reading nextBatch and moving it forward happen under the mutex, so two
 *          workers can never claim the same batch.
 *
 * @param   job    The shared scan job.
 * @param   first  Out: index in options->ports of the claimed batch's first port.
 * @param   count  Out: number of ports in it (job->batchPorts, fewer for the last batch).
 * @return  true if a batch was claimed, false when every batch is already taken.
 */
static bool takeBatch(ScanJob* job, int* first, int* count)
{
	pthread_mutex_lock(&job->lock);
	*first = job->nextBatch;

	if(*first < job->options->portCount) {
		job->nextBatch += job->batchPorts;
	}

	pthread_mutex_unlock(&job->lock);
	if(*first >= job->options->portCount) {
		return false;
	}

	*count = job->options->portCount - *first;
	if(*count > job->batchPorts) {
		*count = job->batchPorts;
	}
	return true;
}

/**
 * @brief   Thread body: open one pcap handle, then claim and scan batches until none is left.
 *
 *          Batches are not assigned in advance: a worker pulls the next one when it is done,
 *          so a worker that gets fast batches (every port answers) simply does more of them.
 *          The capture is opened once, BEFORE the first send, and kept for every batch:
 *          replies can arrive within microseconds, and pcap only sees packets that arrive
 *          after it is open. Every handle sees every reply; matching keeps only this
 *          worker's own. If the capture cannot be opened, the worker leaves and the others
 *          take its share. With speedup 0, the main thread calls this function directly.
 *
 * @param   arg  The ScanJob, shared by every worker.
 * @return  NULL (the signature pthread_create expects).
 */
static void* worker(void* arg)
{
	ScanJob* job = arg;
	pcap_t* capture;
	int first;
	int count;

	capture = openCapture(job->target);
	if(capture == NULL) {
		return NULL;
	}

	while(takeBatch(job, &first, &count)) {
		scanBatch(job, capture, first, count);
		pthread_mutex_lock(&job->lock);
		printf(".");
		fflush(stdout);
		pthread_mutex_unlock(&job->lock);
	}

	pcap_close(capture);
	return NULL;
}

/**
 * @brief   Ports per batch: as many as possible (one wait covers them all), but few enough
 *          to leave a batch for each thread (1024 ports, 250 threads -> 4).
 *
 * @param   options  The parsed options.
 * @return  From 1 to BATCH_PORTS.
 */
static int getBatchPorts(const Options* options)
{
	int ports = BATCH_PORTS;

	if(options->speedup > 0 && options->portCount / options->speedup < ports) {
		ports = options->portCount / options->speedup;
	}
	return (ports > 0 ? ports : 1);
}

/**
 * @brief   Number of batches: portCount / batchPorts, rounded up (50 ports by 16 -> 4 batches).
 *
 * @param   job  The shared scan job.
 * @return  The number of batches.
 */
static int getNumBatches(ScanJob* job)
{
	return (job->options->portCount + job->batchPorts - 1) / job->batchPorts;
}

/**
 * @brief   Number of THREADS to start (not batches): min(speedup, batches).
 *          A thread beyond the number of batches would have nothing to do.
 *
 * @param   job      The shared scan job.
 * @param   batches  The number of batches (getNumBatches()).
 * @return  The number of threads to create; 0 means the main thread does the work.
 */
static int getThreadCount(ScanJob* job, int batches)
{
	return (job->options->speedup < batches ? job->options->speedup : batches);
}

/**
 * @brief   Start the worker threads, then wait for every one of them.
 *
 *          Starts min(speedup, batches) threads, NOT one per batch: the threads share the
 *          batches through takeBatch(). With speedup 0, or if no thread could be created,
 *          the main thread runs worker() itself. If only some threads could be created,
 *          the scan goes on with those.
 *
 * @param   job  The shared scan job: options, target, results table, batch counter, mutex.
 * @return  Nothing. Returns only after every thread has been joined.
 */
static void runWorkers(ScanJob* job)
{
	pthread_t threads[MAX_SPEEDUP];
	int batches = getNumBatches(job);
	int wanted = getThreadCount(job, batches);
	int created = 0;
	int err = 0;

	while(created < wanted && (err = pthread_create(&threads[created], NULL, worker, job)) == 0) {
		created++;
	}

	if(created < wanted) {
		fprintf(stderr, "[ft_nmap] pthread_create: %s (continuing with %d threads)\n", strerror(err), created);
	}

	if(created == 0) {
		worker(job);
	}

	for(int i = 0; i < created; i++) {
		pthread_join(threads[i], NULL);
	}
}

/* --- public API --- */

/**
 * @brief   Choose SCAN_COUNT source ports in a row that are not being scanned.
 *
 *          pcap also shows the packets we send. When we scan our own address, a probe from
 *          port A to port B looks exactly like the reply to a probe from B to A: with no
 *          port on both sides, that can never happen.
 *
 * @param   options  The parsed options; options->ports is sorted.
 * @return  The first of the source ports. Each scanned port moves it by SCAN_COUNT at most,
 *          so it stays under SRC_PORT_BASE + MAX_PORTS * SCAN_COUNT = 46144.
 */
static int pickSrcPortBase(const Options* options)
{
	int base = SRC_PORT_BASE;

	for(int i = 0; i < options->portCount; i++) {
		if(options->ports[i] >= base && options->ports[i] < base + SCAN_COUNT) {
			base = options->ports[i] + 1;
		}
	}
	return base;
}

/**
 * @brief   Scan every selected port of one target with every selected scan.
 *
 *          Fills results[i].port, prints "Scanning..", one dot per batch and the scan time
 *          (time of runWorkers() only: DNS and printing are not counted).
 *
 * @param   skt      The raw socket, shared by every worker.
 * @param   options  The parsed options.
 * @param   target   The resolved target.
 * @param   results  options->portCount zeroed rows (calloc), filled here.
 * @return  0, or -1 if batches were left unscanned (no worker could open a capture).
 */
int scanTarget(
	int skt,
	const Options* options,
	const Target* target,
	PortResult* results)
{
	ScanJob job = {
		.skt = skt,
		.srcPortBase = pickSrcPortBase(options),
		.options = options,
		.target = target,
		.results = results,
		.batchPorts = getBatchPorts(options),
		.nextBatch = 0,
	};
	uint64_t start;

	for(int i = 0; i < options->portCount; i++) {
		results[i].port = options->ports[i];
	}

	if(pthread_mutex_init(&job.lock, NULL) != 0) {
		return (fprintf(stderr, "[ft_nmap] pthread_mutex_init failed\n"), -1);
	}

	printf("Scanning..\n");
	fflush(stdout);
	start = nowMs();
	runWorkers(&job);
	printf("\nScan took %.3f secs\n", (double)(nowMs() - start) / 1000.0);
	pthread_mutex_destroy(&job.lock);

	if(job.nextBatch < options->portCount) {
		return (fprintf(stderr, "[ft_nmap] scan of %s failed\n", target->ip), -1);
	}
	return 0;
}
