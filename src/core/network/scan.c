/**
 * @file    scan.c
 * @brief   Batch-based port scanner with parallel workers.
 *
 *
 * Each worker owns a pcap handle and claims port batches from a shared
 * counter. All workers see every reply; each keeps only those matching
 * its own probes.
 */

#include "ft_nmap.h"

/* --- private API --- */

typedef struct {
    int skt;
    const Options* options;
    const Target* target;
    PortResult* results;
    int nextBatch;
    pthread_mutex_t lock;
} ScanJob;

/* Ports [first, first + count) x selected scans -> probes. Returns how many. */
static int buildBatch(const ScanJob* job, int first, int count, Probe* probes)
{
    int n = 0;

    for(int p = first; p < first + count; p++) {
        for(int s = 0; s < SCAN_COUNT; s++) {
            if(!job->options->scans[s])
                continue;
            probes[n++] = (Probe) {
                .scan = s,
                .src = job->target->source,
                .dst = job->target->addr,
                .srcPort = SRC_PORT_BASE + s,
                .dstPort = job->options->ports[p],
                .ttl = job->options->ttl,
            };
        }
    }
    return n;
}

/*
 * @brief   Send a whole batch, wait once for all its reples, store the verdicts.
 *
 * @param   Job, Capture handle, first, ad count
 * @return  Nothing.
 */
static void scanBatch(ScanJob* job, pcap_t* capture, int first, int count)
{
    Probe probes[BATCH_PORTS * SCAN_COUNT];
    Reply replies[BATCH_PORTS * SCAN_COUNT];
    bool sent[BATCH_PORTS * SCAN_COUNT];
    int n = buildBatch(job, first, count, probes);
    int perPort = n / count;
    bool captured;

    for(int i = 0; i < n; i++)
        sent[i] = (sendProbe(job->skt, &probes[i]) == 0);

    captured = (waitForReplies(capture, probes, replies, n, job->options->timeout) == 0);
    for(int i = 0; i < n; i++) {
        PortResult* result = &job->results[first + i / perPort];

        if(!captured || !sent[i]) {
            result->states[probes[i].scan] = STATE_UNKNOWN;
            continue;
        }

        result->states[probes[i].scan] = classify(probes[i].scan, &replies[i]);
        if(replies[i].received && replies[i].protocol != IPPROTO_ICMP)
            result->ttl = replies[i].ttl;
    }
}

/*
 * @brief
 *
 * @param
 * @return
 * */
static bool takeBatch(ScanJob* job, int* first, int* count)
{
    pthread_mutex_lock(&job->lock);
    *first = job->nextBatch;

    if(*first < job->options->portCount) {
        job->nextBatch += BATCH_PORTS;
    }

    pthread_mutex_unlock(&job->lock);
    if(*first >= job->options->portCount) {
        return false;
    }

    *count = job->options->portCount - *first;
    if(*count > BATCH_PORTS) {
        *count = BATCH_PORTS;
    }
    return true;
}

/*
 * @brief   Takes in a job and runs it done, each worker thread is attributed a batch.
 *          One worker thread has a one pcap handle, then batches until none is left.
 *          Every handle sees every reply; each worker keeps only those matching its probes.
 *
 * @param   arg
 * @return  Nothing.
 */
static void* worker(void* arg)
{
    ScanJob* job = arg;
    pcap_t* capture;
    int first;
    int count;

    pthread_mutex_lock(&job->lock);
    capture = openCapture(job->target);
    pthread_mutex_unlock(&job->lock);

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

/*
 *
 * @brief   A helper function for runWorkers()
 *
 * @param   job
 * @return  Integer; the number of batches
 * */
static int getNumBatches(ScanJob* job)
{
    return (job->options->portCount + BATCH_PORTS - 1) / BATCH_PORTS;
}

/*
 *
 * @brief   A helper function for runWorkers()
 *
 * @param   job
 * @return  Integer; the number of batches
 * */
static int getNumBatchesNeeded(ScanJob* job, int batches)
{
    return (job->options->speedup < batches ? job->options->speedup : batches);
}

/*
 * @brief   Creates a number of batches needed. This depends on the number of ports that need to be scanned, and then
 *          creates the number of threads that correspond to the number of batches.
 *          We need a thread for each batch. A batch can handle 16 ports.
 *
 * @param   ScanJob; a structure that holds details like scan types, target, a nested structure holding the results, and a mutex lock.
 * @return  Nothing.
 */
static void runWorkers(ScanJob* job)
{
    pthread_t threads[MAX_SPEEDUP];
    int batches = getNumBatches(job);
    int wanted = getNumBatchesNeeded(job, batches);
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

    int i = -1;
    while(++i < created) {
        pthread_join(threads[i], NULL);
    }
}

/* --- public API --- */

int scanTarget(
    int skt,
    const Options* options,
    const Target* target,
    PortResult* results)
{
    ScanJob job = {
        .skt = skt,
        .options = options,
        .target = target,
        .results = results,
        .nextBatch = 0,
    };
    uint64_t start;

    int i = -1;
    while(++i < options->portCount) {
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
