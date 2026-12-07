const std = @import("std");
const Handle = std.os.windows.HANDLE;
const Vector = @Vector(4, u64);
const MiB = 1024 * 1024;
const vectors_per_mib = MiB / @sizeOf(Vector);
const reserved_mib = 2048;
const minimum_mib = 64;
const no_mismatch = std.math.maxInt(usize);
const AtomicBool = std.atomic.Value(bool);
var interrupted = AtomicBool.init(false);

const MemoryStatus = extern struct {
    length: u32 = @sizeOf(MemoryStatus),
    memory_load: u32 = 0,
    total_phys: u64 = 0,
    avail_phys: u64 = 0,
    total_commit: u64 = 0,
    avail_commit: u64 = 0,
    total_virtual: u64 = 0,
    avail_virtual: u64 = 0,
    avail_extended_virtual: u64 = 0,
};

const SystemTime = extern struct {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    millisecond: u16,
};

extern "kernel32" fn IsProcessorFeaturePresent(feature: u32) callconv(.winapi) i32;
extern "kernel32" fn GlobalMemoryStatusEx(status: *MemoryStatus) callconv(.winapi) i32;
extern "kernel32" fn VirtualAlloc(address: ?*anyopaque, size: usize, allocation: u32, protection: u32) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn VirtualFree(address: *anyopaque, size: usize, free_type: u32) callconv(.winapi) i32;
extern "kernel32" fn SetConsoleCtrlHandler(handler: *const fn (u32) callconv(.winapi) i32, add: i32) callconv(.winapi) i32;
extern "kernel32" fn GetLastError() callconv(.winapi) u32;
extern "kernel32" fn GetLocalTime(time: *SystemTime) callconv(.winapi) void;
extern "kernel32" fn GetTickCount64() callconv(.winapi) u64;
extern "kernel32" fn Sleep(milliseconds: u32) callconv(.winapi) void;
extern "kernel32" fn CreateFileW(name: [*:0]const u16, access: u32, share: u32, security: ?*anyopaque, disposition: u32, flags: u32, template: ?Handle) callconv(.winapi) Handle;
extern "kernel32" fn CloseHandle(handle: Handle) callconv(.winapi) i32;
extern "kernel32" fn GetStdHandle(which: u32) callconv(.winapi) ?Handle;
extern "kernel32" fn WriteFile(handle: Handle, buffer: [*]const u8, length: u32, written: *u32, overlapped: ?*anyopaque) callconv(.winapi) i32;

extern fn ramcheckFill(buffer: [*]volatile Vector, begin: usize, end: usize, seed: u64, stride: u64, invert: u64) void;
extern fn ramcheckVerify(buffer: [*]const volatile Vector, begin: usize, end: usize, seed: u64, stride: u64, invert: u64, expected: *u64, found: *u64) usize;

const pf_avx2_instructions_available = 40;
const mem_reserve_commit = 0x3000;
const mem_release = 0x8000;
const page_readwrite = 0x04;
const file_append_data = 0x04;
const file_share_read_write = 0x03;
const open_always = 4;
const file_flag_write_through = 0x80000000;
const stdout_handle: u32 = @bitCast(@as(i32, -11));
const stderr_handle: u32 = @bitCast(@as(i32, -12));
const invalid_handle = std.math.maxInt(usize);

const usage =
    "Uso: ramcheck.exe [segundos] [MiB]\n" ++
    "Padrao: 300 segundos, 75% da RAM livre e ao menos 2 GiB de reserva.\n" ++
    "Ctrl+C encerra. Saida: 0 sem erro, 1 divergencia, 2 falha, 130 interrompido.\n";

fn consoleControl(event: u32) callconv(.winapi) i32 {
    if (event != 0 and event != 1) return 0; // Ctrl+C and Ctrl+Break
    interrupted.store(true, .monotonic);
    return 1;
}

const Reporter = struct {
    log: ?Handle,

    fn open() Reporter {
        const handle = CreateFileW(std.unicode.utf8ToUtf16LeStringLiteral("ramcheck.log"), file_append_data, file_share_read_write, null, open_always, file_flag_write_through, null);
        if (@intFromPtr(handle) == invalid_handle) {
            printError("Aviso: nao foi possivel abrir ramcheck.log ({d}).\n", .{GetLastError()});
            return .{ .log = null };
        }
        return .{ .log = handle };
    }

    fn close(self: Reporter) void {
        if (self.log) |handle| _ = CloseHandle(handle);
    }

    fn report(self: *Reporter, comptime fmt: []const u8, args: anytype) void {
        var bytes: [512]u8 = undefined;
        const message = std.fmt.bufPrint(&bytes, fmt, args) catch unreachable;
        writeConsole(stdout_handle, message);
        if (self.log) |handle| {
            var written: u32 = 0;
            if (WriteFile(handle, message.ptr, @intCast(message.len), &written, null) == 0 or written != message.len) {
                printError("Aviso: falha ao gravar ramcheck.log.\n", .{});
                _ = CloseHandle(handle);
                self.log = null;
            }
        }
    }
};

fn writeConsole(which: u32, message: []const u8) void {
    const handle = GetStdHandle(which) orelse return;
    if (@intFromPtr(handle) == invalid_handle) return;
    var remaining = message;
    while (remaining.len != 0) {
        var written: u32 = 0;
        if (WriteFile(handle, remaining.ptr, @intCast(remaining.len), &written, null) == 0 or written == 0) return;
        remaining = remaining[written..];
    }
}

fn printError(comptime fmt: []const u8, args: anytype) void {
    var bytes: [512]u8 = undefined;
    const message = std.fmt.bufPrint(&bytes, fmt, args) catch unreachable;
    writeConsole(stderr_handle, message);
}

const Pattern = struct {
    seed: u64,
    stride: u64,
    invert: u64,
    name: []const u8,
};

const Mismatch = struct {
    byte_offset: usize,
    expected: u64,
    found: u64,
    pattern: []const u8,
};

const Run = struct {
    buffer: [*]Vector,
    seed: u64,
    stop: AtomicBool = AtomicBool.init(false),
    failed: AtomicBool = AtomicBool.init(false),
    verified_mib: std.atomic.Value(u64) = .init(0),
    first_error: Mismatch = undefined,

    fn shouldStop(self: *const Run) bool {
        return self.stop.load(.monotonic) or self.failed.load(.monotonic) or interrupted.load(.monotonic);
    }
};

const Worker = struct {
    thread: std.Thread = undefined,
    covered_mib: usize = 0,
};

fn exercise(run: *Run, worker: *Worker, begin: usize, end: usize) void {
    const stride = 0x9e3779b97f4a7c15;
    const ones = std.math.maxInt(u64);
    var seed = run.seed;
    while (!run.shouldStop()) : (seed +%= stride) {
        const patterns = [_]Pattern{
            .{ .seed = seed, .stride = stride, .invert = 0, .name = "endereco" },
            .{ .seed = seed, .stride = stride, .invert = ones, .name = "endereco invertido" },
            .{ .seed = 0x55aa55aa55aa55aa, .stride = 0, .invert = 0, .name = "alternado" },
            .{ .seed = 0x55aa55aa55aa55aa, .stride = 0, .invert = ones, .name = "alternado invertido" },
            .{ .seed = 0, .stride = 0, .invert = 0, .name = "zeros" },
            .{ .seed = 0, .stride = 0, .invert = ones, .name = "uns" },
        };
        for (patterns) |pattern| {
            var i = begin;
            while (i < end and !run.shouldStop()) : (i += 1) {
                ramcheckFill(run.buffer, i * vectors_per_mib, (i + 1) * vectors_per_mib, pattern.seed, pattern.stride, pattern.invert);
            }
            i = end;
            while (i > begin and !run.shouldStop()) : (i -= 1) {
                var expected: u64 = undefined;
                var found: u64 = undefined;
                const offset = ramcheckVerify(run.buffer, (i - 1) * vectors_per_mib, i * vectors_per_mib, pattern.seed, pattern.stride, pattern.invert, &expected, &found);
                if (offset != no_mismatch) {
                    if (!run.failed.swap(true, .monotonic)) {
                        run.first_error = .{
                            .byte_offset = offset,
                            .expected = expected,
                            .found = found,
                            .pattern = pattern.name,
                        };
                    }
                    break;
                }
            }
            const checked = end - i;
            worker.covered_mib = @max(worker.covered_mib, checked);
            _ = run.verified_mib.fetchAdd(checked, .monotonic);
            if (run.shouldStop()) return;
        }
    }
}

fn parseNumber(arg: []const u8) ?u32 {
    for (arg) |char| if (!std.ascii.isDigit(char)) return null;
    const number = std.fmt.parseInt(u32, arg, 10) catch return null;
    return if (number == 0) null else number;
}

fn usageError() u8 {
    writeConsole(stderr_handle, usage);
    return 2;
}

pub fn main(init: std.process.Init.Minimal) u8 {
    const allocator = std.heap.page_allocator;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const args = init.args.toSlice(arena.allocator()) catch {
        printError("Falha ao ler os argumentos.\n", .{});
        return 2;
    };
    if (args.len == 2 and std.mem.eql(u8, args[1], "--help")) {
        writeConsole(stdout_handle, usage);
        return 0;
    }
    if (args.len > 3) return usageError();
    const seconds = if (args.len >= 2) parseNumber(args[1]) orelse return usageError() else 300;
    const requested = if (args.len == 3) parseNumber(args[2]) orelse return usageError() else 0;
    if (IsProcessorFeaturePresent(pf_avx2_instructions_available) == 0) {
        printError("Este utilitario precisa de suporte a AVX2.\n", .{});
        return 2;
    }

    var memory: MemoryStatus = .{};
    if (GlobalMemoryStatusEx(&memory) == 0) {
        printError("Falha ao consultar a memoria do Windows ({d}).\n", .{GetLastError()});
        return 2;
    }
    const available_mib = @min(memory.avail_phys, memory.avail_commit) / MiB;
    const limit_mib = available_mib -| reserved_mib;
    const target_mib = if (requested == 0) @min(available_mib * 3 / 4, limit_mib) else requested;
    if (target_mib < minimum_mib or target_mib > limit_mib) {
        printError("Informe de {d} a {d} MiB. A reserva minima e de 2 GiB.\n", .{ minimum_mib, limit_mib });
        return 2;
    }

    const cpu_count = std.Thread.getCpuCount() catch 1;
    const workers = allocator.alloc(Worker, @min(@max(1, cpu_count), target_mib / minimum_mib)) catch {
        printError("Falha ao alocar o estado das threads.\n", .{});
        return 2;
    };
    defer allocator.free(workers);
    const address = VirtualAlloc(null, target_mib * MiB, mem_reserve_commit, page_readwrite) orelse {
        printError("Falha ao alocar {d} MiB ({d}).\n", .{ target_mib, GetLastError() });
        return 2;
    };
    defer _ = VirtualFree(address, 0, mem_release);
    if (SetConsoleCtrlHandler(consoleControl, 1) == 0) {
        printError("Falha ao configurar Ctrl+C ({d}).\n", .{GetLastError()});
        return 2;
    }
    defer _ = SetConsoleCtrlHandler(consoleControl, 0);

    var reporter = Reporter.open();
    defer reporter.close();
    var now: SystemTime = undefined;
    GetLocalTime(&now);
    reporter.report("\n{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} | Inicio: {d} MiB, {d} threads, {d} s\n", .{ now.year, now.month, now.day, now.hour, now.minute, now.second, target_mib, workers.len, seconds });

    const start = GetTickCount64();
    const deadline = start + @as(u64, seconds) * 1000;
    var run: Run = .{ .buffer = @ptrCast(@alignCast(address)), .seed = start };
    for (workers, 0..) |*worker, i| {
        worker.* = .{};
        worker.thread = std.Thread.spawn(.{}, exercise, .{
            &run, worker, target_mib * i / workers.len, target_mib * (i + 1) / workers.len,
        }) catch |err| {
            run.stop.store(true, .monotonic);
            for (workers[0..i]) |*started| started.thread.join();
            reporter.report("Falha ao iniciar as threads: {s}\n", .{@errorName(err)});
            return 2;
        };
    }

    var next_report = start + 10_000;
    while (!run.shouldStop()) {
        const tick = GetTickCount64();
        if (tick >= deadline) break;
        if (tick >= next_report) {
            reporter.report("Em andamento: {d} MiB verificados (leituras acumuladas)\n", .{run.verified_mib.load(.monotonic)});
            next_report = tick + 10_000;
        }
        Sleep(@intCast(@min(deadline - tick, 100)));
    }
    run.stop.store(true, .monotonic);
    for (workers) |*worker| worker.thread.join();

    if (run.failed.load(.monotonic)) {
        const first = run.first_error;
        reporter.report("ERRO no padrao {s}, offset 0x{x}, esperado {x:0>16}, lido {x:0>16}, XOR {x:0>16}\n", .{ first.pattern, first.byte_offset, first.expected, first.found, first.expected ^ first.found });
        return 1;
    }
    var covered_mib: usize = 0;
    for (workers) |worker| covered_mib += worker.covered_mib;
    const cancelled = interrupted.load(.monotonic);
    const complete = covered_mib == target_mib;
    reporter.report("{s}: {d}/{d} MiB cobertos, {d} MiB em leituras acumuladas.\n", .{
        if (cancelled) "Interrompido" else if (complete) "Sem erros" else "Incompleto",
        covered_mib,
        target_mib,
        run.verified_mib.load(.monotonic),
    });
    return if (cancelled) 130 else if (complete) 0 else 2;
}
