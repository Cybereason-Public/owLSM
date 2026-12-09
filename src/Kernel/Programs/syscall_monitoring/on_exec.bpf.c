#include "allocators.bpf.h"
#include "fill_event_structs.bpf.h"
#include "k8s_ignored_events.bpf.h"
#include "pids_to_ignore.bpf.h"

#define EXEC_EVENT
#include "tail_calls_manager.bpf.h"

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct command_line_t);
} cmd_scratch SEC(".maps");

statfunc struct command_line_t *capture_execve_cmd(const struct exec_argv_info *argv_info)
{
    int key = 0;
    struct command_line_t *temp_cmd = bpf_map_lookup_elem(&cmd_scratch, &key);
    if (!temp_cmd)
    {
        REPORT_ERROR(GENERIC_ERROR, "bpf_map_lookup_elem failed");
        return NULL;
    }
    if (bpf_probe_read_kernel(temp_cmd, sizeof(struct command_line_t), &empty_command_line_t) != SUCCESS)
    {
        REPORT_ERROR(GENERIC_ERROR, "bpf_probe_read_kernel(empty_command_line_t) failed");
        return NULL;
    }

    if (get_cmd_from_user_argv(temp_cmd, argv_info) != SUCCESS)
    {
        return NULL;
    }

    return temp_cmd;
}

statfunc void ensure_old_process_in_process_cache(pid_t pid)
{
    if (is_process_in_alive_process_cache(pid) == TRUE)
    {
        return;
    }

    struct process_t *old_process = allocate_process_t();
    if (!old_process)
    {
        return;
    }

    if (fill_current_process_t(old_process) != SUCCESS)
    {
        return;
    }

    update_process_in_alive_process_cache(pid, old_process);
}

statfunc void sys_enter_exec(const char *argv, bool is_compat)
{
    if (!is_userspace_program())
    {
        return;
    }

    if (is_current_pid_related())
    {
        return;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    pid_t pid = BPF_CORE_READ(task, tgid);

    struct exec_argv_info info;
    __builtin_memset(&info, 0, sizeof(info));
    info.argv = argv;
    info.is_compat = is_compat;

    if (bpf_map_update_elem(&pid_to_exec_argv_map, &pid, &info, BPF_ANY) != SUCCESS)
    {
        REPORT_ERROR(GENERIC_ERROR, "bpf_map_update_elem failed. pid: %d", pid);
        return;
    }

    ensure_old_process_in_process_cache(pid);
}

#if defined(__TARGET_ARCH_x86)
SEC("fentry/__x64_sys_execve")
int BPF_PROG(handle_x64_sys_execve, const struct pt_regs *regs)
{
    set_hook_name("x64_sys_execve", 14);
    sys_enter_exec((const char *)BPF_CORE_READ(regs, si), false);
    return 0;
}

SEC("fentry/__x64_sys_execveat")
int BPF_PROG(handle_x64_sys_execveat, const struct pt_regs *regs)
{
    set_hook_name("x64_sys_execveat", 16);
    sys_enter_exec((const char *)BPF_CORE_READ(regs, dx), false);
    return 0;
}

// Fallback when fentry/__x64_sys_execveat fails verification due to FWD pt_regs in BTF (<5.15.78): https://github.com/torvalds/linux/commit/9440c42941606af4c379afa3cf8624f0dc43a629
SEC("tracepoint/syscalls/sys_enter_execveat")
int handle_sys_enter_execveat(struct trace_event_raw_sys_enter *ctx)
{
    set_hook_name("sys_enter_execveat", 18);
    sys_enter_exec(get_execveat_argv_from_ctx(ctx), false);
    return 0;
}

SEC("fentry/__ia32_compat_sys_execve")
int BPF_PROG(handle_ia32_compat_sys_execve, const struct pt_regs *regs)
{
    set_hook_name("ia32_compat_sys_execve", 22);
    sys_enter_exec((const char *)(unsigned long)(u32)BPF_CORE_READ(regs, cx), true);
    return 0;
}

SEC("fentry/__ia32_compat_sys_execveat")
int BPF_PROG(handle_ia32_compat_sys_execveat, const struct pt_regs *regs)
{
    set_hook_name("ia32_compat_sys_execveat", 24);
    sys_enter_exec((const char *)(unsigned long)(u32)BPF_CORE_READ(regs, dx), true);
    return 0;
}
#elif defined(__TARGET_ARCH_arm64)
SEC("fentry/__arm64_sys_execve")
int BPF_PROG(handle_arm64_sys_execve, const struct pt_regs *regs)
{
    set_hook_name("arm64_sys_execve", 16);
    sys_enter_exec((const char *)BPF_CORE_READ(regs, regs[1]), false);
    return 0;
}

SEC("fentry/__arm64_sys_execveat")
int BPF_PROG(handle_arm64_sys_execveat, const struct pt_regs *regs)
{
    set_hook_name("arm64_sys_execveat", 18);
    sys_enter_exec((const char *)BPF_CORE_READ(regs, regs[2]), false);
    return 0;
}

SEC("fentry/__arm64_compat_sys_execve")
int BPF_PROG(handle_arm64_compat_sys_execve, const struct pt_regs *regs)
{
    set_hook_name("arm64_compat_sys_execve", 23);
    sys_enter_exec((const char *)(unsigned long)(u32)BPF_CORE_READ(regs, regs[1]), true);
    return 0;
}

SEC("fentry/__arm64_compat_sys_execveat")
int BPF_PROG(handle_arm64_compat_sys_execveat, const struct pt_regs *regs)
{
    set_hook_name("arm64_compat_sys_execveat", 25);
    sys_enter_exec((const char *)(unsigned long)(u32)BPF_CORE_READ(regs, regs[2]), true);
    return 0;
}
#else
#error "Unsupported target architecture for on_exec.bpf.c"
#endif

SEC("lsm/bprm_creds_from_file")
int BPF_PROG(bprm_creds_from_file, struct linux_binprm *bprm)
{
    set_hook_name("bprm_creds_from_file", 20);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    pid_t pid = BPF_CORE_READ(task, tgid);

    struct exec_argv_info *argv_info_ptr = bpf_map_lookup_elem(&pid_to_exec_argv_map, &pid);
    if (!argv_info_ptr)
    {
        return ALLOW;
    }

    const struct exec_argv_info argv_info = *argv_info_ptr;
    bpf_map_delete_elem(&pid_to_exec_argv_map, &pid);

    const struct command_line_t *cmd = capture_execve_cmd(&argv_info);
    if (!cmd)
    {
        REPORT_ERROR(GENERIC_ERROR, "capture_execve_cmd failed, using empty command line. pid: %d", pid);
        cmd = &empty_command_line_t;
    }

    struct event_t *event = allocate_event_with_basic_stats_map();
    if (!event)
    {
        REPORT_ERROR(GENERIC_ERROR, "allocate_event_with_basic_stats_map returned null");
        return ALLOW;
    }

    event->type = EXEC;
    struct process_t *old_process = get_process_from_alive_process_cache(pid);
    if (!old_process)
    {
        REPORT_ERROR(GENERIC_ERROR, "get_process_from_alive_process_cache retuned null. pid: %d", pid);
        goto allow_event;
    }
    if (bpf_probe_read_kernel(&event->process, sizeof(struct process_t), old_process) != SUCCESS)
    {
        REPORT_ERROR(GENERIC_ERROR, "bpf_probe_read_kernel failed pid: %d", pid);
        goto allow_event;
    }
    fill_event_parent_process_from_cache(&event->process, &event->parent_process);

    if (fill_process_t_from_bprm(&event->data.exec.new_process, bprm, cmd) != SUCCESS)
    {
        REPORT_ERROR(GENERIC_ERROR, "fill_process_t_from_bprm failed pid: %d", pid);
        goto allow_event;
    }

    // fill_current_process_t() uses task->real_parent. If the original parent exited and reaped, task->real_parent will be the current parent (likely pid 1) which is not what we want.
    event->data.exec.new_process.ppid = event->process.ppid;
    event->data.exec.new_process.unique_ppid_id = event->process.unique_ppid_id;

    /*
    The flow of a container creation is:
    1) `runc` is a host process
    2) `runc` forks and child exec's into the `runc init` process. Both are still in host cgroup.
    3) `runc` adds the child pid to the new container cgroup.
    4) NRI `Start/ContainerCreated` hooks are called and update the `cgroup_id_to_container_id` map, which tells us a new container was created.
       - all the hooks up to now had both processes as host processes with container_id = 0. So the cache still has both processes as host processes with container_id = 0.
       - From this moment we can treat `runc init` as a container process. However, we decided to keep treating it as a host process. Here are the reasons:
         * Treating it as a host event means the first events out of this container will be of the entrypoint process which is "easier to grasp" by less technical users.
         * Treating it as a container process will require us to update the `old_process` container_id & cgroup_id.
         * It was created as a host process, and usually owlsm doesn't update such fields (if it was cmdline, identity, process name those are worth updating from compute vs value standpoint).
    5) `runc init` exec's into the user defined container entrypoint.
       We update the container_id of the new process, as its not updated by `fill_process_t_from_bprm`, so before the update its 0.
    */
    fill_process_container_id(&event->data.exec.new_process);

    if (update_process_in_alive_process_cache(pid, &event->data.exec.new_process) != SUCCESS)
    {
        REPORT_ERROR(GENERIC_ERROR, "update_process_in_alive_process_cache failed pid: %d", pid);
        goto allow_event;
    }

    // This looks at the old_process, which if is `runc init` we treat it as a host process.
    if (should_ignore_container(&event->process.container_id))
    {
        goto allow_event;
    }

    reset_tail_counter();
    do_tail_call(ctx, &exec_prog_array);
    return ALLOW;

allow_event:
    return ALLOW;
}

SEC("lsm/bprm_creds_from_file")
int BPF_PROG(bprm_creds_from_file_2, struct linux_binprm *bprm)
{
    set_hook_name("bprm_creds_from_file_2", 22);
    return generic_tail_call();
}

char LICENSE[] SEC("license") = "GPL";
