#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace py = pybind11;

namespace {

constexpr const char* kSpaceSymbol = "\xE2\x96\x81";
constexpr const char* kReplacementCharacter = "\xEF\xBF\xBD";

size_t Utf8CodepointCount(const std::string& value) {
  size_t count = 0;
  for (size_t i = 0; i < value.size();) {
    const unsigned char first = static_cast<unsigned char>(value[i]);
    size_t length = 1;
    if (first >= 0xF0) {
      length = 4;
    } else if (first >= 0xE0) {
      length = 3;
    } else if (first >= 0xC0) {
      length = 2;
    }
    ++count;
    i += std::min(length, value.size() - i);
  }
  return count;
}

std::string EncodeUtf8(char32_t codepoint) {
  char buffer[4] = {};
  size_t length = 1;
  if (codepoint <= 0x7F) {
    buffer[0] = static_cast<char>(codepoint);
  } else if (codepoint <= 0x7FF) {
    length = 2;
    buffer[0] = static_cast<char>(0xC0 | (codepoint >> 6));
    buffer[1] = static_cast<char>(0x80 | (codepoint & 0x3F));
  } else if (codepoint <= 0xFFFF) {
    length = 3;
    buffer[0] = static_cast<char>(0xE0 | (codepoint >> 12));
    buffer[1] = static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F));
    buffer[2] = static_cast<char>(0x80 | (codepoint & 0x3F));
  } else {
    length = 4;
    buffer[0] = static_cast<char>(0xF0 | (codepoint >> 18));
    buffer[1] = static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F));
    buffer[2] = static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F));
    buffer[3] = static_cast<char>(0x80 | (codepoint & 0x3F));
  }
  return std::string(buffer, length);
}

bool StartsWithBytes(const std::string& value, const char* prefix) {
  const size_t prefix_length = std::strlen(prefix);
  return value.size() >= prefix_length &&
         std::memcmp(value.data(), prefix, prefix_length) == 0;
}

void ReplaceAllBytes(std::string* value, const std::string& from,
                     const std::string& to) {
  if (from.empty()) return;
  size_t position = 0;
  while ((position = value->find(from, position)) != std::string::npos) {
    value->replace(position, from.size(), to);
    position += to.size();
  }
}

struct Utf8Unit {
  int status;  // 1: valid, 0: invalid one byte, -1: incomplete
  char32_t codepoint = 0;
  int length = 1;
};

Utf8Unit DecodeUtf8Prefix(const std::string& data) {
  const unsigned char first = static_cast<unsigned char>(data[0]);
  if (first < 0x80) {
    return {1, static_cast<char32_t>(first), 1};
  }

  int expected = 1;
  if (0xC2 <= first && first <= 0xDF) {
    expected = 2;
  } else if (0xE0 <= first && first <= 0xEF) {
    expected = 3;
  } else if (0xF0 <= first && first <= 0xF4) {
    expected = 4;
  } else {
    return {0, 0, 1};
  }

  if (data.size() < static_cast<size_t>(expected)) {
    return {-1, 0, expected};
  }

  for (int i = 1; i < expected; ++i) {
    const unsigned char trail = static_cast<unsigned char>(data[i]);
    if (trail < 0x80 || trail > 0xBF) return {0, 0, 1};
  }

  char32_t codepoint = 0;
  bool valid = false;
  if (expected == 2) {
    codepoint = ((first & 0x1F) << 6) | (data[1] & 0x3F);
    valid = codepoint >= 0x80;
  } else if (expected == 3) {
    codepoint = ((first & 0x0F) << 12) | ((data[1] & 0x3F) << 6) |
                (data[2] & 0x3F);
    valid = codepoint >= 0x0800 &&
            (codepoint < 0xD800 ||
             (codepoint >= 0xE000 && codepoint <= 0x10FFFF));
  } else {
    codepoint = ((first & 0x07) << 18) | ((data[1] & 0x3F) << 12) |
                ((data[2] & 0x3F) << 6) | (data[3] & 0x3F);
    valid = codepoint >= 0x10000 &&
            (codepoint < 0xD800 ||
             (codepoint >= 0xE000 && codepoint <= 0x10FFFF));
  }

  return valid ? Utf8Unit{1, codepoint, expected} : Utf8Unit{0, 0, 1};
}

struct MappingRecord {
  int input_index;
  int id;
  std::string piece;
  int start;
  int end;
};

struct ByteEntry {
  int byte_value;
  int input_index;
  int id;
  std::string piece;
};

struct Config {
  Config(int piece_size_value, std::vector<std::string> pieces_value,
         std::vector<int> byte_ids_value, std::vector<int> control_ids_value,
         std::vector<int> unknown_ids_value, bool bos_space_enabled_value,
         bool remove_extra_whitespaces_value,
         std::string unknown_surface_value)
      : piece_size(piece_size_value),
        pieces(std::move(pieces_value)),
        bos_space_enabled(bos_space_enabled_value),
        remove_extra_whitespaces(remove_extra_whitespaces_value),
        unknown_surface(std::move(unknown_surface_value)) {
    for (int id : byte_ids_value) byte_ids.insert(id);
    for (int id : control_ids_value) control_ids.insert(id);
    for (int id : unknown_ids_value) unknown_ids.insert(id);
  }

  int piece_size = 0;
  std::vector<std::string> pieces;
  std::unordered_set<int> byte_ids;
  std::unordered_set<int> control_ids;
  std::unordered_set<int> unknown_ids;
  bool bos_space_enabled = true;
  bool remove_extra_whitespaces = false;
  std::string unknown_surface;
};

struct Chunk {
  std::string text;
  int start = 0;
  int end = 0;
  int id_start = 0;
  int id_end = 0;
  std::vector<int> ids;
  std::vector<std::string> pieces;
  std::string kind;
  std::vector<std::pair<int, int>> offsets;
};

py::dict ChunkToDict(const Chunk& chunk) {
  py::dict result;
  result["text"] = chunk.text;
  result["start"] = chunk.start;
  result["end"] = chunk.end;
  result["id_start"] = chunk.id_start;
  result["id_end"] = chunk.id_end;
  result["kind"] = chunk.kind;

  py::list ids;
  for (int id : chunk.ids) ids.append(id);
  result["ids"] = ids;

  py::list pieces;
  for (const std::string& piece : chunk.pieces) pieces.append(piece);
  result["pieces"] = pieces;

  py::list offsets;
  for (const auto& offset : chunk.offsets) {
    offsets.append(py::make_tuple(offset.first, offset.second));
  }
  result["piece_offsets"] = offsets;
  return result;
}

class PyListSink {
 public:
  explicit PyListSink(py::list* output) : output_(output) {}
  void Emit(const Chunk& chunk) { output_->append(ChunkToDict(chunk)); }

 private:
  py::list* output_;
};

class SegmentSink {
 public:
  void Emit(const Chunk& chunk) {
    if (!has_) {
      aggregate_ = chunk;
      has_ = true;
      return;
    }
    aggregate_.text += chunk.text;
    aggregate_.end = chunk.end;
    aggregate_.id_start = std::min(aggregate_.id_start, chunk.id_start);
    aggregate_.id_end = std::max(aggregate_.id_end, chunk.id_end);
    aggregate_.ids.insert(aggregate_.ids.end(), chunk.ids.begin(),
                           chunk.ids.end());
    aggregate_.pieces.insert(aggregate_.pieces.end(), chunk.pieces.begin(),
                             chunk.pieces.end());
    aggregate_.offsets.insert(aggregate_.offsets.end(), chunk.offsets.begin(),
                              chunk.offsets.end());
    if (aggregate_.kind != chunk.kind) {
      aggregate_.kind = "segment";
    }
  }

  py::object Result() const {
    if (!has_) return py::none();
    return ChunkToDict(aggregate_);
  }

 private:
  bool has_ = false;
  Chunk aggregate_;
};

class StreamingDecoderNative {
 public:
  explicit StreamingDecoderNative(std::shared_ptr<Config> config)
      : config_(std::move(config)),
        piece_size_(config_->piece_size),
        pieces_(config_->pieces),
        byte_ids_(config_->byte_ids),
        control_ids_(config_->control_ids),
        unknown_ids_(config_->unknown_ids),
        bos_space_enabled_(config_->bos_space_enabled),
        remove_extra_whitespaces_(config_->remove_extra_whitespaces),
        unknown_surface_(config_->unknown_surface) {
    Reset();
  }

  py::list AddIds(const std::vector<int>& ids) {
    py::list result;
    PyListSink sink(&result);
    for (int id : ids) ProcessId(id, sink);
    return result;
  }

  py::object AddSegment(const std::vector<int>& ids) {
    SegmentSink sink;
    for (int id : ids) ProcessId(id, sink);
    return sink.Result();
  }

  py::list Finish() {
    finished_ = true;
    py::list result;
    PyListSink sink(&result);
    ProcessByteQueue(sink, true);
    return result;
  }

  py::object FinishSegment() {
    finished_ = true;
    SegmentSink sink;
    ProcessByteQueue(sink, true);
    return sink.Result();
  }

  py::list Flush() {
    py::list result;
    PyListSink sink(&result);
    ProcessByteQueue(sink, false);
    return result;
  }

  void Reset() {
    input_count_ = 0;
    output_length_ = 0;
    text_.clear();
    bos_whitespace_pending_ = true;
    finished_ = false;
    byte_pending_.clear();
    mappings_.clear();
  }

  std::string text() const { return text_; }
  int consumed_input_count() const { return input_count_; }
  bool finished() const { return finished_; }
  int pending_piece_count() const {
    return static_cast<int>(byte_pending_.size());
  }

  py::list pending_ids() const {
    py::list result;
    for (const ByteEntry& entry : byte_pending_) result.append(entry.id);
    return result;
  }

  py::dict OffsetMapping() const {
    py::dict result;
    result["text"] = text_;
    py::list ids;
    py::list pieces;
    py::list offsets;
    for (const MappingRecord& mapping : mappings_) {
      ids.append(mapping.id);
      pieces.append(mapping.piece);
      offsets.append(py::make_tuple(mapping.start, mapping.end));
    }
    result["ids"] = ids;
    result["pieces"] = pieces;
    result["offsets"] = offsets;
    return result;
  }

 private:
  static int ByteValue(const std::string& piece) {
    return std::stoi(piece.substr(3, 2), nullptr, 16);
  }

  void AddMapping(int input_index, int id, const std::string& piece,
                  int start, int end) {
    mappings_.push_back({input_index, id, piece, start, end});
  }

  template <typename Sink>
  void EmitByteReplacement(const ByteEntry& entry, Sink& sink) {
    const int start = output_length_;
    text_ += kReplacementCharacter;
    output_length_ += 1;
    const int end = output_length_;
    AddMapping(entry.input_index, entry.id, entry.piece, start, end);
    Chunk chunk;
    chunk.text = kReplacementCharacter;
    chunk.start = start;
    chunk.end = end;
    chunk.id_start = entry.input_index;
    chunk.id_end = entry.input_index + 1;
    chunk.ids = {entry.id};
    chunk.pieces = {entry.piece};
    chunk.kind = "byte_replacement";
    chunk.offsets = {{start, end}};
    sink.Emit(chunk);
  }

  template <typename Sink>
  void ProcessByteQueue(Sink& sink, bool force) {
    while (!byte_pending_.empty()) {
      std::string data;
      data.reserve(byte_pending_.size());
      for (const ByteEntry& entry : byte_pending_) {
        data.push_back(static_cast<char>(entry.byte_value));
      }

      const Utf8Unit unit = DecodeUtf8Prefix(data);
      if (unit.status == -1 && !force) break;
      if (unit.status == -1 || unit.status == 0) {
        EmitByteReplacement(byte_pending_[0], sink);
        byte_pending_.erase(byte_pending_.begin());
        continue;
      }

      const std::string character = EncodeUtf8(unit.codepoint);
      const int start = output_length_;
      text_ += character;
      output_length_ += 1;
      const int end = output_length_;

      Chunk chunk;
      chunk.text = character;
      chunk.start = start;
      chunk.end = end;
      chunk.id_start = byte_pending_[0].input_index;
      chunk.id_end = byte_pending_[unit.length - 1].input_index + 1;
      chunk.kind = "byte_fallback";

      for (int index = 0; index < unit.length; ++index) {
        const ByteEntry& entry = byte_pending_[index];
        const int mapping_end = index == unit.length - 1 ? end : start;
        chunk.offsets.emplace_back(start, mapping_end);
        AddMapping(entry.input_index, entry.id, entry.piece, start,
                   mapping_end);
        chunk.ids.push_back(entry.id);
        chunk.pieces.push_back(entry.piece);
      }

      sink.Emit(chunk);
      byte_pending_.erase(byte_pending_.begin(),
                          byte_pending_.begin() + unit.length);
    }
  }

  template <typename Sink>
  void ProcessId(int id, Sink& sink) {
    const int input_index = input_count_;
    const std::string& piece = pieces_.at(id);

    if (byte_ids_.count(id)) {
      byte_pending_.push_back({ByteValue(piece), input_index, id, piece});
      ProcessByteQueue(sink, false);
      ++input_count_;
      return;
    }

    ProcessByteQueue(sink, true);
    if (output_length_ > 0) bos_whitespace_pending_ = false;

    if (control_ids_.count(id)) {
      AddMapping(input_index, id, piece, output_length_, output_length_);
      ++input_count_;
      return;
    }

    const int start = output_length_;
    std::string decoded;
    bool has_bos_space = false;
    std::string kind = "piece";

    if (unknown_ids_.count(id)) {
      decoded = unknown_surface_;
      kind = "unknown";
    } else {
      decoded = piece;
      if (bos_space_enabled_ && bos_whitespace_pending_ &&
          StartsWithBytes(decoded, kSpaceSymbol)) {
        decoded.erase(0, std::strlen(kSpaceSymbol));
        has_bos_space = true;
        if (remove_extra_whitespaces_) has_bos_space = false;
      }
      if (StartsWithBytes(decoded, kSpaceSymbol)) {
        decoded.replace(0, std::strlen(kSpaceSymbol), " ");
      }
      ReplaceAllBytes(&decoded, kSpaceSymbol, " ");
    }

    text_ += decoded;
    output_length_ += static_cast<int>(Utf8CodepointCount(decoded));
    const int end = output_length_;
    AddMapping(input_index, id, piece, start, end);

    if (!decoded.empty()) {
      Chunk chunk;
      chunk.text = decoded;
      chunk.start = start;
      chunk.end = end;
      chunk.id_start = input_index;
      chunk.id_end = input_index + 1;
      chunk.ids = {id};
      chunk.pieces = {piece};
      chunk.kind = kind;
      chunk.offsets = {{start, end}};
      sink.Emit(chunk);
    }

    if (has_bos_space || output_length_ > 0) {
      bos_whitespace_pending_ = false;
    }
    ++input_count_;
  }

  std::shared_ptr<Config> config_;
  const int& piece_size_;
  const std::vector<std::string>& pieces_;
  const std::unordered_set<int>& byte_ids_;
  const std::unordered_set<int>& control_ids_;
  const std::unordered_set<int>& unknown_ids_;
  const bool& bos_space_enabled_;
  const bool& remove_extra_whitespaces_;
  const std::string& unknown_surface_;

  int input_count_ = 0;
  int output_length_ = 0;
  std::string text_;
  bool bos_whitespace_pending_ = true;
  bool finished_ = false;
  std::vector<ByteEntry> byte_pending_;
  std::vector<MappingRecord> mappings_;
};

}  // namespace

PYBIND11_MODULE(_streaming_native, module) {
  py::class_<Config, std::shared_ptr<Config>> config(module, "StreamingConfig");
  config.def(py::init<int, std::vector<std::string>, std::vector<int>,
                      std::vector<int>, std::vector<int>, bool, bool,
                      std::string>());

  py::class_<StreamingDecoderNative> decoder(module, "StreamingDecoder");
  decoder.def(py::init<std::shared_ptr<Config>>())
      .def("add_ids", &StreamingDecoderNative::AddIds)
      .def("add_delta", &StreamingDecoderNative::AddSegment)
      .def("add_segment", &StreamingDecoderNative::AddSegment)
      .def("finish", &StreamingDecoderNative::Finish)
      .def("finish_delta", &StreamingDecoderNative::FinishSegment)
      .def("finish_segment", &StreamingDecoderNative::FinishSegment)
      .def("flush", &StreamingDecoderNative::Flush)
      .def("reset", &StreamingDecoderNative::Reset)
      .def("offset_mapping", &StreamingDecoderNative::OffsetMapping)
      .def_property_readonly("text", &StreamingDecoderNative::text)
      .def_property_readonly("consumed_input_count",
                             &StreamingDecoderNative::consumed_input_count)
      .def_property_readonly("finished", &StreamingDecoderNative::finished)
      .def_property_readonly("pending_piece_count",
                             &StreamingDecoderNative::pending_piece_count)
      .def_property_readonly("pending_ids",
                             &StreamingDecoderNative::pending_ids);
}
