---
title: "VPB"
ko: "볼륨 매개변수 블록"
kind: "struct"
aliases: ["Volume parameter block"]
summary: "저장 장치와 그 위에 탑재된 파일 시스템 볼륨의 관계를 표현한다."
defined_in: "Windows 자료형·I/O"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

저장 장치와 그 위에 탑재된 파일 시스템 볼륨의 관계를 표현한다.

## 헷갈리는 점

볼륨 위에서 열린 개별 파일을 나타내는 FILE_OBJECT와 다르다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `VPB` 표기를 확인한다.

## 공식 레퍼런스 (Microsoft Learn)

> The volume parameter block (VPB) structure is used to map a device object that represents a mounted file system volume to a device object that represents a physical or virtual disk device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[VPB.Type|Type]] — VPB 유형
- [[VPB.Size|Size]] — VPB 크기
- [[VPB.Flags|Flags]] — VPB 플래그
- [[VPB.VolumeLabelLength|VolumeLabelLength]] — 볼륨 레이블 길이
- [[VPB.DeviceObject|DeviceObject]] — 파일 시스템 장치 객체
- [[VPB.RealDevice|RealDevice]] — 실제 디스크 장치 객체
- [[VPB.SerialNumber|SerialNumber]] — 볼륨 일련 번호
- [[VPB.ReferenceCount|ReferenceCount]] — VPB 참조 횟수
- [[VPB.VolumeLabel|VolumeLabel]] — 볼륨 레이블

### 출처

- Microsoft Learn: [VPB](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_vpb)
