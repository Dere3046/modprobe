// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel_read_file.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/task_work.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "core.h"
#include "patch.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#include "kernel/module/internal.h"
#else
#include "kernel/module-internal.h"
#endif

static char *module_path;
module_param(module_path, charp, 0444);

static unsigned long __nocfi noinline modprobe_resolve(const char *name)
{
	unsigned long addr = 0;

	if (kallrecon_klp) {
		addr = kallrecon_klp(name);
	}
	if (!addr) {
		addr = kallsyms_name_to_addr(name);
	}
	return addr;
}

static long __nocfi noinline modprobe_load_module(const char __user *params)
{
	struct load_info info = {};
	void *buf = NULL;
	struct file *f;
	ssize_t len;
	long ret;
	int (*load_module_fn)(struct load_info *info, const char __user *uargs, int flags);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	ssize_t (*kernel_read_file_fn)(struct file *file, loff_t offset, void **buf,
				       size_t buf_size, size_t *file_size,
				       enum kernel_read_file_id id);
#else
	int (*kernel_read_file_fn)(struct file *file, loff_t offset, void **buf,
				   size_t buf_size, size_t *file_size,
				   enum kernel_read_file_id id);
#endif
	struct file *(*filp_open_fn)(const char *, int, umode_t);
	int (*filp_close_fn)(struct file *, fl_owner_t id);

	load_module_fn = (void *)modprobe_resolve("load_module");
	kernel_read_file_fn = (void *)modprobe_resolve("kernel_read_file");
	filp_open_fn = (void *)modprobe_resolve("filp_open");
	filp_close_fn = (void *)modprobe_resolve("filp_close");
	if (!load_module_fn || !kernel_read_file_fn || !filp_open_fn || !filp_close_fn) {
		pr_err("[modprobe] required kernel symbol not found\n");
		return -ENOSYS;
	}

	f = filp_open_fn(module_path, O_RDONLY, 0);
	if (IS_ERR_OR_NULL(f)) {
		ret = f ? PTR_ERR(f) : -ENOENT;
		pr_err("[modprobe] open module failed: %ld\n", ret);
		return ret;
	}

	len = kernel_read_file_fn(f, 0, &buf, INT_MAX, NULL, READING_MODULE);
	if (len < 0) {
		pr_err("[modprobe] read module failed: %zd\n", len);
		ret = len;
		goto out_close_file;
	}
	info.hdr = buf;
	info.len = (unsigned long)len;

	ret = patch_module(buf, (size_t)len, modprobe_resolve);
	pr_info("[modprobe] patch_module result: %ld\n", ret);
	if (ret) {
		vfree(buf);
		goto out_close_file;
	}

	ret = load_module_fn(&info, params, 0);
	pr_info("[modprobe] load_module result: %ld\n", ret);

out_close_file:
	filp_close_fn(f, NULL);

	return ret;
}

static void modprobe_task_work(struct callback_head *head)
{
	struct pt_regs *regs = current_pt_regs();
	char __user *params;
	long ret;

	if (!current->mm || !regs) {
		pr_err("[modprobe] no user context\n");
		return;
	}

	params = (char __user *)(regs->sp - sizeof(""));
	ret = copy_to_user(params, "", sizeof(""));
	if (ret) {
		pr_err("[modprobe] create user params: %ld\n", ret);
		return;
	}

	ret = modprobe_load_module(params);
	if (ret) {
		pr_err("[modprobe] load_module failed: %ld\n", ret);
	} else {
		pr_info("[modprobe] load_module success\n");
	}
}

static struct callback_head modprobe_work = {
	.func = modprobe_task_work,
};

static int __init __nocfi modprobe_init(void)
{
	int ret;
	int (*task_work_add_fn)(struct task_struct *task, struct callback_head *twork,
				enum task_work_notify_mode mode);

	pr_info("[modprobe] init\n");

	if (!module_path || !*module_path) {
		pr_err("[modprobe] please specify module_path in cmdline\n");
		return -EINVAL;
	}
	pr_info("[modprobe] module to load: %s\n", module_path);

	find_kallsyms_base();
	if (!klnum_val || !kallrecon_klp) {
		pr_err("[modprobe] KallRecon initialization failed\n");
		return -ENOSYS;
	}

	task_work_add_fn = (void *)modprobe_resolve("task_work_add");
	if (!task_work_add_fn) {
		pr_err("[modprobe] task_work_add not found\n");
		return -ENOSYS;
	}

	ret = task_work_add_fn(current, &modprobe_work, TWA_RESUME);
	if (ret) {
		pr_err("[modprobe] task_work_add failed: %d\n", ret);
		return -ENOSYS;
	}

	return 0;
}

static void __exit modprobe_exit(void)
{
	pr_info("[modprobe] exit\n");
}

module_init(modprobe_init);
module_exit(modprobe_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("dere3046");
MODULE_DESCRIPTION("modprobe");
