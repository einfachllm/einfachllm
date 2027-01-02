//! Thin binary entry point for OSS `einfachllm`.
//!
//! All gateway logic lives in the `einfachllm` library crate (`lib.rs`);
//! out-of-tree / enterprise wrapper binaries define their own `main.rs` and
//! pass registered extensions to [`einfachllm::run_with_extensions`].

/// Every request body is parsed into a tree of small allocations, and a
/// request with many tool schemas makes thousands of them. glibc's malloc
/// serializes the worker threads on its arena locks there: they wait on each
/// other with CPU to spare, and latency climbs long before the cores are busy.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> Result<(), String> {
    einfachllm::run_with_extensions(einfachllm::extension::Extensions::new())
}
