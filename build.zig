const std = @import("std");

pub fn build(b: *std.Build) void {
    const optimize = b.option(std.builtin.Optimize, "optimize", "Optimization mode");
    const target = std.Target.Query{
        .cpu_arch = .x86_64,
        .cpu_model = .baseline,
        .os_tag = .windows,
    };
    var avx2_target = target;
    avx2_target.cpu_features_add = std.Target.x86.featureSet(&.{.avx2});
    const kernel = b.addObject(.{
        .name = "ramcheck-kernel",
        .root_module = b.createModule(.{
            .root_source_file = b.path("kernel.zig"),
            .target = b.resolveTargetQuery(avx2_target),
            .optimize = optimize orelse .fast,
        }),
    });
    const exe = b.addExecutable(.{
        .name = "ramcheck",
        .root_module = b.createModule(.{
            .root_source_file = b.path("main.zig"),
            .target = b.resolveTargetQuery(target),
            .optimize = optimize orelse .small,
            .strip = (optimize orelse .small) != .debug,
        }),
    });
    exe.root_module.addObject(kernel);
    exe.root_module.linkSystemLibrary("kernel32", .{});
    b.installArtifact(exe);
}
