/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#include "sqlitefilter.h"

namespace cms {
namespace storage {

namespace {

using cert::FilterField;
using cert::FilterNode;
using cert::FilterValue;
using cert::FilterValueKind;
using cert::isComparisonField;
using cert::comparisonLooksForward;

const char *columnOf(const FilterField field) {
    switch (field) {
        case FilterField::Serial: return "serial";
        case FilterField::Name: return "CN";
        case FilterField::Org: return "O";
        case FilterField::Unit: return "u.value";
        case FilterField::Country: return "C";
        case FilterField::State: return "status";
        case FilterField::Issued: case FilterField::IssuedBefore: case FilterField::IssuedAfter: return "not_before";
        case FilterField::Expires: case FilterField::ExpiresBefore: case FilterField::ExpiresAfter: return "not_after";
        case FilterField::RenewBy: case FilterField::RenewBefore: case FilterField::RenewAfter: return "renew_by";
        case FilterField::Changed: case FilterField::ChangedBefore: case FilterField::ChangedAfter:
            return "status_date";
        default: return nullptr;
    }
}

std::string toLikePattern(const std::string &text, bool &has_wildcard) {
    std::string out;
    has_wildcard = false;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '\\' && i + 1 < text.size() && text[i + 1] == '*') {
            out += "*";
            ++i;
            continue;
        }
        if (c == '*') { out += '%'; has_wildcard = true; continue; }
        if (c == '%' || c == '_' || c == '\\') { out += '\\'; }
        out += c;
    }
    return out;
}

bool isPushable(const FilterNode &test) {
    if (columnOf(test.field) == nullptr) return false;
    for (const auto &value : test.values) {
        if (value.kind == FilterValueKind::Regex) return false;
    }
    return !test.values.empty();
}

std::string conditionFor(const FilterNode &test, const bool negated, std::vector<FilterValue> &bindings) {
    const auto *column = columnOf(test.field);
    std::string joined;
    for (const auto &value : test.values) {
        std::string one;
        switch (value.kind) {
            case FilterValueKind::Status:
            case FilterValueKind::Number:
                one = std::string(column) + " = ?";
                bindings.push_back(value);
                break;
            case FilterValueKind::Instant:
                if (isComparisonField(test.field)) {
                    one = std::string(column) + (comparisonLooksForward(test.field) ? " <= ?" : " >= ?");
                    bindings.push_back(value);
                } else {
                    one = std::string(column) + " >= ? AND " + column + " < ?";
                    FilterValue from = value, to = value;
                    to.number = value.number_end ? value.number_end : value.number + 1;
                    bindings.push_back(from);
                    bindings.push_back(to);
                }
                break;
            case FilterValueKind::DayRange: {
                one = std::string(column) + " >= ? AND " + column + " < ?";
                FilterValue from = value, to = value;
                to.number = value.number_end;
                bindings.push_back(from);
                bindings.push_back(to);
                break;
            }
            case FilterValueKind::Text: {
                bool has_wildcard = false;
                FilterValue bound = value;
                bound.text = toLikePattern(value.text, has_wildcard);
                one = std::string(column) + (has_wildcard ? " LIKE ? ESCAPE '\\'" : " = ? COLLATE NOCASE");
                bindings.push_back(bound);
                break;
            }
            case FilterValueKind::Regex: return "1";
        }
        if (test.field == FilterField::Unit)
            one = "EXISTS (SELECT 1 FROM cert_subject_units u WHERE u.serial = c.serial AND (" + one + "))";
        joined += (joined.empty() ? "(" : " OR ") + one;
    }
    joined += ")";
    return negated ? "NOT " + joined : joined;
}

std::string buildCondition(const FilterNode &node, std::vector<FilterValue> &bindings) {
    switch (node.kind) {
        case FilterNode::Kind::Test:
            return isPushable(node) ? conditionFor(node, false, bindings) : "1";
        case FilterNode::Kind::Not: {
            const auto &test = *node.children.front();
            if (test.kind != FilterNode::Kind::Test || !isPushable(test)) return "1";
            return conditionFor(test, true, bindings);
        }
        case FilterNode::Kind::And:
        case FilterNode::Kind::Or: {
            const char *joiner = node.kind == FilterNode::Kind::And ? " AND " : " OR ";
            std::string out;
            for (const auto &child : node.children) {
                out += (out.empty() ? "(" : joiner) + buildCondition(*child, bindings);
            }
            out += ")";
            return out;
        }
    }
    return "1";
}

}  // namespace

SqliteFilter compileSqliteFilter(const cert::CertFilter &filter) {
    SqliteFilter compiled;
    if (filter.expression()) compiled.condition = buildCondition(*filter.expression(), compiled.bindings);
    return compiled;
}

}  // namespace storage
}  // namespace cms
