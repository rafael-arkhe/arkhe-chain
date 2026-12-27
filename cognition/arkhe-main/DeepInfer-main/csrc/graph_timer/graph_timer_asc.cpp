#include "graph_timer.hpp"

#include <stdexcept>

namespace deepinfer::graph_timer {

void BorrowedEventView::record(int64_t stream, bool capture_external) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

void BorrowedEventView::synchronize() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

bool BorrowedEventView::query() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

float BorrowedEventView::elapsed_time(const BorrowedEventView &end_event) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

bool BorrowedEventView::operator==(const BorrowedEventView &other) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

bool BorrowedEventView::operator==(const OwnedEventHandle &other) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

std::size_t BorrowedEventView::hash() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

OwnedEventHandle::OwnedEventHandle() { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

void OwnedEventHandle::record(int64_t stream, bool capture_external) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

void OwnedEventHandle::synchronize() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

bool OwnedEventHandle::query() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

float OwnedEventHandle::elapsed_time(const OwnedEventHandle &end_event) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

BorrowedEventView OwnedEventHandle::view() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

bool OwnedEventHandle::operator==(const OwnedEventHandle &other) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

bool OwnedEventHandle::operator==(const BorrowedEventView &other) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

std::size_t OwnedEventHandle::hash() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

BorrowedEventView EventRecordNodeHandle::get_event() const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

void EventRecordNodeHandle::set_event(const OwnedEventHandle &event) {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

GraphHandle::GraphHandle(py::object graph) : graph_(std::move(graph)) {}

std::vector<EventRecordNodeHandle> GraphHandle::get_event_record_nodes() const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

bool GraphHandle::operator==(const GraphHandle &other) const {
    throw std::runtime_error("NPU graph timer primitives are not implemented yet");
}

std::size_t GraphHandle::hash() const { throw std::runtime_error("NPU graph timer primitives are not implemented yet"); }

} // namespace deepinfer::graph_timer
