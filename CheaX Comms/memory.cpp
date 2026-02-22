#ifndef DRIVER_CPP
#define DRIVER_CPP

#include "driver.hpp"
#include "../Auth/skStr.h"
#include <chrono>
#include <vector>
#include <winternl.h>

#ifndef NTSTATUS
typedef LONG NTSTATUS;
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

struct ProcessListCache {
	std::vector<std::pair<std::wstring, uint32_t>> processes;
	std::chrono::steady_clock::time_point lastUpdate = std::chrono::steady_clock::now();
	static constexpr int CACHE_REFRESH_MS = 500; 

	bool ShouldRefresh() const {
		auto now = std::chrono::steady_clock::now();
		auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastUpdate).count();
		return elapsed >= CACHE_REFRESH_MS || processes.empty();
	}

	void UpdateTimestamp() {
		lastUpdate = std::chrono::steady_clock::now();
	}
};

static ProcessListCache g_processCache;

auto driver::communicate_t::get_process_pid(
	const std::wstring& proc_name) -> const std::uint32_t
{
	// Check cache first
	if (!g_processCache.ShouldRefresh()) {
		for (const auto& [name, pid] : g_processCache.processes) {
			if (name == proc_name) {
				return pid;
			}
		}
	}

	typedef struct _SYSTEM_PROCESS_INFORMATION {
		ULONG NextEntryOffset;
		ULONG NumberOfThreads;
		LARGE_INTEGER Reserved[3];
		LARGE_INTEGER CreateTime;
		LARGE_INTEGER UserTime;
		LARGE_INTEGER KernelTime;
		UNICODE_STRING ImageName;
		ULONG BasePriority;
		HANDLE UniqueProcessId;
		HANDLE InheritedFromUniqueProcessId;
		ULONG HandleCount;
		ULONG SessionId;
		ULONG_PTR PageDirectoryBase;
		SIZE_T PeakVirtualSize;
		SIZE_T VirtualSize;
		ULONG PageFaultCount;
		SIZE_T PeakWorkingSetSize;
		SIZE_T WorkingSetSize;
		SIZE_T QuotaPeakPagedPoolUsage;
		SIZE_T QuotaPagedPoolUsage;
		SIZE_T QuotaPeakNonPagedPoolUsage;
		SIZE_T QuotaNonPagedPoolUsage;
		SIZE_T PagefileUsage;
		SIZE_T PeakPagefileUsage;
		SIZE_T PrivatePageCount;
	} SYSTEM_PROCESS_INFORMATION, * PSYSTEM_PROCESS_INFORMATION;

	typedef NTSTATUS(NTAPI* _NtQuerySystemInformation)(
		ULONG SystemInformationClass,
		PVOID SystemInformation,
		ULONG SystemInformationLength,
		PULONG ReturnLength
		);

	HMODULE ntdll = GetModuleHandleA("ntdll.dll");
	if (!ntdll) return 0;

	_NtQuerySystemInformation NtQuerySystemInformation =
		(_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
	if (!NtQuerySystemInformation) {
		PROCESSENTRY32 proc_info;
		proc_info.dwSize = sizeof(proc_info); 
		HANDLE proc_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL);
		if (proc_snapshot == INVALID_HANDLE_VALUE) {
			return 0;
		}
		Process32First(proc_snapshot, &proc_info);
		if (!wcscmp(proc_info.szExeFile, proc_name.c_str())) {
			CloseHandle(proc_snapshot);
			return proc_info.th32ProcessID;
		}
		while (Process32Next(proc_snapshot, &proc_info)) {
			if (!wcscmp(proc_info.szExeFile, proc_name.c_str())) {
				CloseHandle(proc_snapshot);
				return proc_info.th32ProcessID;
			}
		}
		CloseHandle(proc_snapshot);
		return 0;
	}

	ULONG bufferSize = 0;
	NtQuerySystemInformation(5, NULL, 0, &bufferSize); // SystemProcessInformation = 5

	if (bufferSize == 0) return 0;

	std::vector<BYTE> buffer(bufferSize);
	NTSTATUS status = NtQuerySystemInformation(5, buffer.data(), bufferSize, &bufferSize);

	if (!NT_SUCCESS(status)) {
		PROCESSENTRY32 proc_info;
		proc_info.dwSize = sizeof(proc_info);
		HANDLE proc_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL);
		if (proc_snapshot == INVALID_HANDLE_VALUE) {
			return 0;
		}
		Process32First(proc_snapshot, &proc_info);
		if (!wcscmp(proc_info.szExeFile, proc_name.c_str())) {
			CloseHandle(proc_snapshot);
			return proc_info.th32ProcessID;
		}
		while (Process32Next(proc_snapshot, &proc_info)) {
			if (!wcscmp(proc_info.szExeFile, proc_name.c_str())) {
				CloseHandle(proc_snapshot);
				return proc_info.th32ProcessID;
			}
		}
		CloseHandle(proc_snapshot);
		return 0;
	}

	g_processCache.processes.clear();
	PSYSTEM_PROCESS_INFORMATION pInfo = (PSYSTEM_PROCESS_INFORMATION)buffer.data();
	uint32_t foundPid = 0;

	for (;;) {
		if (pInfo->ImageName.Buffer && pInfo->ImageName.Length > 0) {
			std::wstring imageName(pInfo->ImageName.Buffer, pInfo->ImageName.Length / sizeof(WCHAR));
			uint32_t pid = (uint32_t)(ULONG_PTR)pInfo->UniqueProcessId;

			g_processCache.processes.push_back({ imageName, pid });

			if (imageName == proc_name) {
				foundPid = pid;
			}
		}

		if (pInfo->NextEntryOffset == 0) {
			break;
		}

		pInfo = (PSYSTEM_PROCESS_INFORMATION)((PUCHAR)pInfo + pInfo->NextEntryOffset);
	}

	g_processCache.UpdateTimestamp();

	return foundPid;
}

auto driver::communicate_t::send_cmd(
	void* data,
	requests code) -> bool
{
	if (!data || !code)
		return false;

	IO_STATUS_BLOCK block;
	invoke_data request{ 0 };

	request.unique = requests::invoke_unique;
	request.data = data;
	request.code = code;

	auto result =
		direct_device_control(
			this->m_handle,
			nullptr,
			nullptr,
			nullptr,
			&block,
			0,
			&request,
			sizeof(request),
			&request,
			sizeof(request));

	return result == 0;
}

auto driver::communicate_t::initialize_handle() -> bool
{
	this->m_handle = CreateFileA(device_name, GENERIC_READ, 0, 0, 3, 0x00000080, 0);
	if (this->m_handle != INVALID_HANDLE_VALUE) {
		return true;
	}
	return false;
}

auto driver::communicate_t::attach(
	int a_pid) -> bool
{
	if (!a_pid)
		return false;

	if (this->m_pid != a_pid) {
		this->dtb = 0; // Force DTB refresh
	}

	this->m_pid = a_pid;

	this->dtb = this->get_dtb(a_pid);
	if (!this->dtb) {
		// std::cout << skCrypt("[!] Failed to resolve DTB for PID: ").decrypt() << a_pid << std::endl;
		return false;
	}

	// std::cout << skCrypt("[+] Attached to PID: ").decrypt() << a_pid << skCrypt(" | DTB: 0x").decrypt() << std::hex << this->dtb << std::dec << std::endl;
	return true;
}


auto driver::communicate_t::get_image_base(
	const char* module_name) -> const std::uintptr_t
{
	base_invoke data{ 0 };

	data.pid = this->m_pid;
	data.handle = 0;
	data.name = module_name;

	this->send_cmd(
		&data,
		invoke_base);

	return data.handle;
}

auto driver::communicate_t::write(
	const std::uintptr_t address,
	void* buffer,
	const std::size_t size) -> bool
{
	if (!this->dtb) {
		// std::cout << skCrypt("[!] DTB not resolved, cannot write!").decrypt() << std::endl;
		return false;
	}

	write_invoke data{ 0 };

	data.pid = this->m_pid;
	data.directory_table = this->dtb;
	data.address = address;
	data.buffer = buffer;
	data.size = size;

	auto result =
		this->send_cmd(
			&data,
			invoke_write);

	if (!result) {
		std::cout << skCrypt("[!] Write failed - PID: ").decrypt()
			<< this->m_pid << skCrypt(" | Addr: 0x").decrypt() << std::hex << address
			<< skCrypt(" | Size: ").decrypt() << std::dec << size << std::endl;
	}

	return result;
}

auto driver::communicate_t::read(
	const std::uintptr_t address,
	void* buffer,
	const std::size_t size) -> bool
{
	if (!this->dtb) {
		// std::cout << skCrypt("[!] DTB not resolved, cannot read!").decrypt() << std::endl;
		return false;
	}

	read_invoke data{ 0 };

	data.pid = this->m_pid;
	data.dtb = this->dtb;
	data.address = address;
	data.buffer = buffer;
	data.size = size;

	auto result =
		this->send_cmd(
			&data,
			invoke_read);

	if (!result) {
		std::cout << skCrypt("[!] Read failed - PID: ").decrypt()
			<< this->m_pid << skCrypt(" | Addr: 0x").decrypt() << std::hex << address
			<< skCrypt(" | Size: ").decrypt() << std::dec << size << std::endl;
	}

	return result;
}

auto driver::communicate_t::read_kernel(
	const uintptr_t address,
	void* buffer,
	const size_t size,
	const uint32_t memory_type) -> bool
{
	read_kernel_invoke data{ 0 };

	data.address = address;
	data.buffer = buffer;
	data.size = size;
	data.memory_type = memory_type;

	auto result =
		this->send_cmd(
			&data,
			invoke_read_kernel
		);

	return result;
}

auto driver::communicate_t::translate_address(
	std::uintptr_t virtual_address,
	std::uintptr_t directory_base) -> const std::uintptr_t
{
	translate_invoke data{ 0 };

	data.virtual_address = virtual_address;
	data.directory_base = directory_base;
	data.physical_address = nullptr;

	this->send_cmd(
		&data,
		invoke_translate
	);

	return reinterpret_cast<std::uintptr_t>(data.physical_address);
}

auto driver::communicate_t::get_dtb(
	std::uint32_t pid) -> const std::uintptr_t
{
	dtb_invoke data{ 0 };

	data.pid = pid;
	data.dtb = 0;

	auto result =
		this->send_cmd(
			&data,
			invoke_dtb
		);

	if (!result) {
		return 0;
	}

	return data.dtb;
}

auto driver::communicate_t::hide_process(
	uint32_t pid) -> bool
{
	hide_process_invoke data{ 0 };
	data.process_id = pid;

	auto result = this->send_cmd(
		&data,
		invoke_hide_process
	);

	if (result) {
	}
	else {
	}

	return result;
}


#endif