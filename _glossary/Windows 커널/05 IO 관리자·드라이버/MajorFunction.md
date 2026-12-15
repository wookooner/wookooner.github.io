---
title: "MajorFunction"
ko: "디스패치 루틴 표"
kind: field
aliases: ["DRIVER_OBJECT.MajorFunction", "Dispatch routine", "디스패치 루틴", "PDRIVER_DISPATCH"]
summary: "DRIVER_OBJECT 안의 디스패치 루틴 표. IRP 종류(IRP_MJ_*)별로 어떤 함수가 처리할지 적는다."
defined_in: "DRIVER_OBJECT의 필드"
related: ["[[DRIVER_OBJECT]]", "[[IRP_MJ codes]]", "[[IRP_MJ_DEVICE_CONTROL]]", "[[IRP]]"]
status: draft
---

## 어떻게 쓰이나

- `PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1];` — 인덱스가 [[IRP_MJ codes|IRP_MJ_* 번호]].
- 예: `DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = MyDeviceControl;`
- 디스패치 루틴 형태: `NTSTATUS Dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);`
- 채우지 않은 칸은 기본 함수(`IopInvalidDeviceRequest`)가 들어가 `STATUS_INVALID_DEVICE_REQUEST`를 돌려준다.

## 헷갈리는 점

- 드라이버 리버싱의 출발점: `DriverEntry`에서 `MajorFunction+0x70`(x64에서 인덱스 0xE × 8) 위치에 쓰는 함수가 IOCTL 처리기다.

## 확인 방법

- `!drvobj <이름> 2`
