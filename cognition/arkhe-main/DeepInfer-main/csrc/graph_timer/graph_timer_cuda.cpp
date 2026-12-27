#include "graph_timer.hpp"

#include <functional>

#include <cuda_runtime.h>

#include <c10/cuda/CUDAException.h>

namespace deepinfer::graph_timer {

namespace {

cudaEvent_t checked_event_ptr(const std::unique_ptr<void, EventDeleter> &event, const char *ctx) {
    TORCH_CHECK(event != nullptr, "FAIL_CLOSED: ", ctx, " requires a live OwnedEventHandle (null/moved-from)");
    return reinterpret_cast<cudaEvent_t>(event.get());
}

cudaStream_t checked_stream(int64_t stream, bool capture_external) {
    if (capture_external) {
        TORCH_CHECK(stream != 0, "FAIL_CLOSED: capture_external event record requires a non-null CUDA stream");
        return reinterpret_cast<cudaStream_t>(stream);
    }
    return stream == 0 ? static_cast<cudaStream_t>(nullptr) : reinterpret_cast<cudaStream_t>(stream);
}

void record_raw_event(cudaEvent_t event, int64_t stream, bool capture_external) {
    unsigned int flags = capture_external ? cudaEventRecordExternal : cudaEventRecordDefault;
    C10_CUDA_CHECK(cudaEventRecordWithFlags(event, checked_stream(stream, capture_external), flags));
}

void synchronize_raw_event(cudaEvent_t event) { C10_CUDA_CHECK(cudaEventSynchronize(event)); }

bool query_raw_event(cudaEvent_t event) {
    cudaError_t res = cudaEventQuery(event);
    if (res == cudaErrorNotReady) {
        // Not-ready is expected; clear the sticky runtime error state.
        (void)cudaGetLastError();
        return false;
    }
    C10_CUDA_CHECK(res);
    return true;
}

float elapsed_time_raw_events(cudaEvent_t start_event, cudaEvent_t end_event) {
    float ms = 0.0f;
    C10_CUDA_CHECK(cudaEventElapsedTime(&ms, start_event, end_event));
    return ms;
}

} // namespace

void EventDeleter::operator()(void *raw_event) const noexcept {
    if (raw_event == nullptr) {
        return;
    }
    const cudaError_t err = cudaEventDestroy(static_cast<cudaEvent_t>(raw_event));
    if (err != cudaSuccess && err != cudaErrorCudartUnloading) {
        // Clear sticky runtime error during teardown without throwing from a noexcept deleter.
        (void)cudaGetLastError();
    }
}

BorrowedEventView::BorrowedEventView(int64_t raw_event) : raw_event_(raw_event) {
    (void)checked_handle<cudaEvent_t>(raw_event_, "BorrowedEventView");
}

void BorrowedEventView::record(int64_t stream, bool capture_external) const {
    record_raw_event(checked_handle<cudaEvent_t>(raw_event_, "BorrowedEventView::record"), stream, capture_external);
}

void BorrowedEventView::synchronize() const {
    synchronize_raw_event(checked_handle<cudaEvent_t>(raw_event_, "BorrowedEventView::synchronize"));
}

bool BorrowedEventView::query() const {
    return query_raw_event(checked_handle<cudaEvent_t>(raw_event_, "BorrowedEventView::query"));
}

float BorrowedEventView::elapsed_time(const BorrowedEventView &end_event) const {
    cudaEvent_t start_raw = checked_handle<cudaEvent_t>(raw_event_, "BorrowedEventView::elapsed_time(start)");
    cudaEvent_t end_raw = checked_handle<cudaEvent_t>(end_event.raw_event_, "BorrowedEventView::elapsed_time(end)");
    return elapsed_time_raw_events(start_raw, end_raw);
}

bool BorrowedEventView::operator==(const BorrowedEventView &other) const { return raw_event_ == other.raw_event_; }

bool BorrowedEventView::operator==(const OwnedEventHandle &other) const { return raw_event_ == other.raw_event_address(); }

std::size_t BorrowedEventView::hash() const { return std::hash<int64_t>{}(raw_event_); }

OwnedEventHandle::OwnedEventHandle() {
    cudaEvent_t event = nullptr;
    C10_CUDA_CHECK(cudaEventCreate(&event));
    TORCH_CHECK(event != nullptr, "FAIL_CLOSED: cudaEventCreate returned null cudaEvent_t");
    event_.reset(static_cast<void *>(event));
}

void OwnedEventHandle::record(int64_t stream, bool capture_external) const {
    record_raw_event(checked_event_ptr(event_, "OwnedEventHandle::record"), stream, capture_external);
}

void OwnedEventHandle::synchronize() const { synchronize_raw_event(checked_event_ptr(event_, "OwnedEventHandle::synchronize")); }

bool OwnedEventHandle::query() const { return query_raw_event(checked_event_ptr(event_, "OwnedEventHandle::query")); }

float OwnedEventHandle::elapsed_time(const OwnedEventHandle &end_event) const {
    cudaEvent_t start_raw = checked_event_ptr(event_, "OwnedEventHandle::elapsed_time(start)");
    cudaEvent_t end_raw = checked_event_ptr(end_event.event_, "OwnedEventHandle::elapsed_time(end)");
    return elapsed_time_raw_events(start_raw, end_raw);
}

BorrowedEventView OwnedEventHandle::view() const {
    cudaEvent_t raw = checked_event_ptr(event_, "OwnedEventHandle::view");
    return BorrowedEventView(reinterpret_cast<int64_t>(raw));
}

int64_t OwnedEventHandle::raw_event_address() const noexcept {
    return event_ != nullptr ? reinterpret_cast<int64_t>(event_.get()) : 0;
}

bool OwnedEventHandle::operator==(const OwnedEventHandle &other) const { return raw_event_address() == other.raw_event_address(); }

bool OwnedEventHandle::operator==(const BorrowedEventView &other) const { return raw_event_address() == other.raw_event_; }

std::size_t OwnedEventHandle::hash() const { return std::hash<int64_t>{}(raw_event_address()); }

EventRecordNodeHandle::EventRecordNodeHandle(int64_t raw_node, int64_t raw_graph_exec, py::object graph_owner)
    : graph_owner_(std::move(graph_owner)), raw_node_(raw_node), raw_graph_exec_(raw_graph_exec) {
    (void)checked_handle<cudaGraphNode_t>(raw_node_, "EventRecordNodeHandle raw_node");
    (void)checked_handle<cudaGraphExec_t>(raw_graph_exec_, "EventRecordNodeHandle raw_graph_exec");
    TORCH_CHECK(!graph_owner_.is_none(), "FAIL_CLOSED: EventRecordNodeHandle requires a non-None graph_owner");
}

BorrowedEventView EventRecordNodeHandle::get_event() const {
    cudaGraphNode_t node = checked_handle<cudaGraphNode_t>(raw_node_, "EventRecordNodeHandle::get_event raw_node");
    cudaEvent_t event = nullptr;
    C10_CUDA_CHECK(cudaGraphEventRecordNodeGetEvent(node, &event));
    TORCH_CHECK(event != nullptr, "FAIL_CLOSED: cudaGraphEventRecordNodeGetEvent returned null cudaEvent_t");
    return BorrowedEventView(reinterpret_cast<int64_t>(event));
}

void EventRecordNodeHandle::set_event(const OwnedEventHandle &event) {
    cudaGraphExec_t graph_exec =
        checked_handle<cudaGraphExec_t>(raw_graph_exec_, "EventRecordNodeHandle::set_event raw_graph_exec");
    cudaGraphNode_t node = checked_handle<cudaGraphNode_t>(raw_node_, "EventRecordNodeHandle::set_event raw_node");
    cudaEvent_t raw_event = checked_event_ptr(event.event_, "EventRecordNodeHandle::set_event");
    C10_CUDA_CHECK(cudaGraphExecEventRecordNodeSetEvent(graph_exec, node, raw_event));
}

GraphHandle::GraphHandle(py::object graph) : graph_(std::move(graph)) {
    TORCH_CHECK(!graph_.is_none(), "FAIL_CLOSED: GraphHandle requires a non-None graph object");
    raw_graph_ = graph_.attr("raw_cuda_graph")().cast<int64_t>();
    raw_graph_exec_ = graph_.attr("raw_cuda_graph_exec")().cast<int64_t>();
    (void)checked_handle<cudaGraph_t>(raw_graph_, "GraphHandle raw_cuda_graph");
    (void)checked_handle<cudaGraphExec_t>(raw_graph_exec_, "GraphHandle raw_cuda_graph_exec");
}

std::vector<EventRecordNodeHandle> GraphHandle::get_event_record_nodes() const {
    cudaGraph_t raw_graph = checked_handle<cudaGraph_t>(raw_graph_, "GraphHandle::get_event_record_nodes raw_graph");
    (void)checked_handle<cudaGraphExec_t>(raw_graph_exec_, "GraphHandle::get_event_record_nodes raw_graph_exec");
    size_t num = 0;
    C10_CUDA_CHECK(cudaGraphGetNodes(raw_graph, nullptr, &num));
    std::vector<cudaGraphNode_t> raw_nodes(num, nullptr);
    if (num > 0) {
        C10_CUDA_CHECK(cudaGraphGetNodes(raw_graph, raw_nodes.data(), &num));
    }
    std::vector<EventRecordNodeHandle> nodes;
    for (cudaGraphNode_t raw_node : raw_nodes) {
        TORCH_CHECK(raw_node != nullptr, "FAIL_CLOSED: cudaGraphGetNodes returned null cudaGraphNode_t");
        cudaGraphNodeType type;
        C10_CUDA_CHECK(cudaGraphNodeGetType(raw_node, &type));
        if (type != cudaGraphNodeTypeEventRecord) {
            continue;
        }
        nodes.push_back(EventRecordNodeHandle(reinterpret_cast<int64_t>(raw_node), raw_graph_exec_, graph_));
    }
    return nodes;
}

bool GraphHandle::operator==(const GraphHandle &other) const { return raw_graph_exec_ == other.raw_graph_exec_; }

std::size_t GraphHandle::hash() const { return std::hash<int64_t>{}(raw_graph_exec_); }

} // namespace deepinfer::graph_timer
