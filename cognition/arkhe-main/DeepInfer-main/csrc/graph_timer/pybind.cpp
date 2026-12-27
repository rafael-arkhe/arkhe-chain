#include "graph_timer.hpp"

#include <memory>

namespace deepinfer::graph_timer {

void pymodule_init(pybind11::module &m) {
    py::class_<OwnedEventHandle, std::unique_ptr<OwnedEventHandle>>(m, "OwnedEventHandle")
        .def(py::init<>(), "Create a fresh owned event.")
        .def("record", &OwnedEventHandle::record, "Record on a stream; capture_external sets the external flag for capture.",
            py::arg("stream"), py::arg("capture_external"))
        .def("synchronize", &OwnedEventHandle::synchronize, py::call_guard<py::gil_scoped_release>(), "Block until the event completes.")
        .def("query", &OwnedEventHandle::query, "Whether the event has completed.")
        .def("elapsed_time", &OwnedEventHandle::elapsed_time, "Milliseconds from this event to one recorded later.", py::arg("end_event"))
        .def("view", &OwnedEventHandle::view, "Return a non-owning BorrowedEventView referencing this event.")
        .def(
            "__eq__", [](const OwnedEventHandle &self, const OwnedEventHandle &other) { return self == other; }, py::is_operator(),
            "Whether both handles refer to the same event.")
        .def(
            "__eq__", [](const OwnedEventHandle &self, const BorrowedEventView &other) { return self == other; }, py::is_operator(),
            "Whether this owned handle and a borrowed view refer to the same event.")
        .def("__hash__", &OwnedEventHandle::hash, "Hash over the event referred to.");

    py::class_<BorrowedEventView>(m, "BorrowedEventView")
        .def("record", &BorrowedEventView::record, "Record on a stream; capture_external sets the external flag for capture.",
            py::arg("stream"), py::arg("capture_external"))
        .def("synchronize", &BorrowedEventView::synchronize, py::call_guard<py::gil_scoped_release>(), "Block until the event completes.")
        .def("query", &BorrowedEventView::query, "Whether the event has completed.")
        .def("elapsed_time", &BorrowedEventView::elapsed_time, "Milliseconds from this event to one recorded later.", py::arg("end_event"))
        .def(
            "__eq__", [](const BorrowedEventView &self, const BorrowedEventView &other) { return self == other; }, py::is_operator(),
            "Whether both views refer to the same event.")
        .def(
            "__eq__", [](const BorrowedEventView &self, const OwnedEventHandle &other) { return self == other; }, py::is_operator(),
            "Whether this borrowed view and an owned handle refer to the same event.")
        .def("__hash__", &BorrowedEventView::hash, "Hash over the event referred to.");

    py::class_<EventRecordNodeHandle>(m, "EventRecordNodeHandle")
        .def("get_event", &EventRecordNodeHandle::get_event, py::keep_alive<0, 1>(),
            "Non-owning view of the event this record node records.")
        .def("set_event", &EventRecordNodeHandle::set_event, "Swap the owned event this record node records into.", py::arg("event"));

    py::class_<GraphHandle>(m, "GraphHandle")
        .def(py::init<py::object>(), py::arg("graph"), "Wrap a captured platform graph; raw handles are extracted per platform.")
        .def("get_event_record_nodes", &GraphHandle::get_event_record_nodes, py::keep_alive<0, 1>(),
            "Event-record nodes of the captured graph.")
        .def(
            "__eq__", [](const GraphHandle &self, const GraphHandle &other) { return self == other; }, py::is_operator(),
            "Whether both handles refer to the same graph.")
        .def("__hash__", &GraphHandle::hash, "Hash over the graph referred to.");
}

} // namespace deepinfer::graph_timer
