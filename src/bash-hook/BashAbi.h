#pragma once
#include <cstddef>
#include <cstdint>
// Bash 5.3 x64/MSYS ABI. Source: command.h, variables.h and hashlib.h.
// The executable/runtime hash checks in GuardInitialize still gate this layout.
// Only borrowed pointers; allocation/deallocation stays in the owning runtime.
namespace bash {
enum CommandKind : int {
    CmFor,
    CmCase,
    CmWhile,
    CmIf,
    CmSimple,
    CmSelect,
    CmConnection,
    CmFunctionDef,
    CmUntil,
    CmGroup,
    CmArithmetic,
    CmConditional,
    CmArithmeticFor,
    CmSubshell,
    CmCoproc
};
enum RedirectKind : int {
    Output,
    Input,
    InputAppend,
    Append,
    HereDocument,
    HereString,
    DuplicateInput,
    DuplicateOutput,
    HereDocumentStripTabs,
    Close,
    ErrorAndOutput,
    InputOutput,
    OutputForce,
    DuplicateInputWord,
    DuplicateOutputWord,
    MoveInput,
    MoveOutput,
    MoveInputWord,
    MoveOutputWord,
    AppendErrorAndOutput
};
inline constexpr int WordQuoted = 1 << 1;
inline constexpr int WordAssignment = 1 << 2;
inline constexpr int CommandInhibitExpansion = 0x20;
inline constexpr int RedirectVariableAssign = 1;
struct Word {
    char* text;
    int flags;
};
struct Words {
    Words* next;
    Word* word;
};
union RedirectEnd {
    int fd;
    Word* word;
};
struct Redirect {
    Redirect* next;
    RedirectEnd from;
    int privateFlags, flags, kind;
    RedirectEnd to;
    char* eof;
};
struct Command {
    int kind, flags, line;
    Redirect* redirects;
    void* value;
};
struct Simple {
    int flags, line;
    Words* words;
    Redirect* redirects;
};
struct Connection {
    int flags;
    Command *first, *second;
    int connector;
};
struct Loop {
    int flags, line;
    Word* name;
    Words* values;
    Command* body;
};
struct ArithmeticLoop {
    int flags, line;
    Words *init, *test, *step;
    Command* body;
};
struct Conditional {
    int flags;
    Command *test, *yes, *no;
};
struct While {
    int flags;
    Command *test, *body;
};
struct Group {
    int flags;
    Command* body;
};
struct Subshell {
    int flags, line;
    Command* body;
};
struct Function {
    int flags, line;
    Word* name;
    Command* body;
    char* file;
};
struct Pattern {
    Pattern* next;
    Words* words;
    Command* body;
    int flags;
};
struct Case {
    int flags, line;
    Word* word;
    Pattern* patterns;
};
struct Coproc {
    int flags;
    char* name;
    Command* body;
};
struct Variable {
    char *name, *value, *exportString;
    void *dynamicValue, *assignFunction;
    int attributes, context;
};
struct Bucket {
    Bucket* next;
    char* key;
    void* data;
    std::uint32_t hash;
    int timesFound;
};
struct HashTable {
    Bucket** buckets;
    int bucketCount, entryCount;
};
struct VariableContext {
    char* name;
    int scope, flags;
    VariableContext *up, *down;
    HashTable* table;
};
inline constexpr int VariableFunction = 0x0000008;
inline constexpr int VariableNameRef = 0x0000800;
inline constexpr int VariableInvisible = 0x0001000;
inline constexpr unsigned NameRefLimit = 8;
static_assert(offsetof(Command, value) == 24 && sizeof(Command) == 32);
static_assert(offsetof(Redirect, to) == 32 && sizeof(Redirect) == 48);
static_assert(offsetof(Subshell, body) == 8 && sizeof(Subshell) == 16);
static_assert(offsetof(Variable, dynamicValue) == 24 && offsetof(Variable, attributes) == 40 && sizeof(Variable) == 48);
static_assert(offsetof(VariableContext, table) == 32 && sizeof(VariableContext) == 40);
static_assert(sizeof(HashTable) == 16 && offsetof(Bucket, data) == 16 && sizeof(Bucket) == 32);
} // namespace bash
