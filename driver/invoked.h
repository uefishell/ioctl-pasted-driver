#pragma once

namespace CheaX
{
    auto io_dispatch(
        PDEVICE_OBJECT device_object,
        IRP* irp) -> NTSTATUS
    {
        UNREFERENCED_PARAMETER(device_object);

        auto buffer = reinterpret_cast<invoke_data*>(
        irp->AssociatedIrp.SystemBuffer);

        if (!buffer)
        {
        irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        imports(IofCompleteRequest)(irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
        }

        switch (buffer->code)
        {
        case invoke_base:
        {
            if (request::get_module_base(buffer) != driver::status::successful_operation)
            {
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        }
        case invoke_read:
        {
            if (request::read_memory(buffer) != driver::status::successful_operation)
            {
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        }
        case invoke_write:
        {
            if (request::write_memory(buffer) != driver::status::successful_operation)
            {
                print_dbg(_(" [dispatch] -> write failed\n"));
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        }
        case invoke_read_kernel:
        {
            if (request::mm_copy_kernel(buffer) != driver::status::successful_operation)
            {
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        }
        case invoke_translate:
        {
            if (request::translate_address(buffer) != driver::status::successful_operation)
            {
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        }
        case invoke_dtb:
        {
            if (request::get_dtb(buffer) != driver::status::successful_operation)
            {
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        }
        case invoke_hide_process:
        {
            if (request::hide_process(buffer) != driver::status::successful_operation)
            {
                print_dbg(_(" [dispatch] -> hide_process failed\n"));
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        }
        default:
            print_dbg(_(" [dispatch] -> unknown request code: %d\n"), buffer->code);
            irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (irp->IoStatus.Status != STATUS_UNSUCCESSFUL &&
            irp->IoStatus.Status != STATUS_INVALID_PARAMETER)
        {
            irp->IoStatus.Status = STATUS_SUCCESS;
        }

        imports(IofCompleteRequest)(irp, IO_NO_INCREMENT);
        return irp->IoStatus.Status;
    }

    auto io_close(
        PDEVICE_OBJECT device_object,
        IRP* irp) -> long
    {
        UNREFERENCED_PARAMETER(device_object);

        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = 0;
        imports(IofCompleteRequest)(irp, IO_NO_INCREMENT);

        return STATUS_SUCCESS;
    }
}