---
title: "파일 시스템 드라이버"
ko: "File system driver"
kind: concept
aliases: ["File system driver", "FSD", "IFS", "Installable File System"]
summary: "디스크의 파일·디렉터리를 구현하는 드라이버(NTFS, FAT 등). IRP_MJ_CREATE로 '열기'를 처리한다. 장치를 노출하는 다른 드라이버도 같은 열기 경로를 거친다."
defined_in: "ntfs.sys, fastfat.sys, npfs.sys 등 · IFS 인터페이스 (ntifs.h)"
related: ["[[IRP_MJ codes]]", "[[SL_FORCE_ACCESS_CHECK]]", "[[Minifilter]]", "[[Device stack]]", "[[Named pipe]]", "[[Reparse point]]", "[[NTFS]]", "[[FAT]]"]
status: draft
---

## 어떻게 쓰이나

- 볼륨 장치에 붙어 `IRP_MJ_CREATE`/`READ`/`WRITE`/`FILE_SYSTEM_CONTROL` 등을 처리한다. 미니필터는 그 위에 끼어든다. → [[Minifilter]]
- 열기 요청의 보안 판단은 "실효 모드"로 한다. NTFS의 `NtfsEffectiveMode`: `IRP_MJ_CREATE` + [[SL_FORCE_ACCESS_CHECK]]면 UserMode, 아니면 `Irp->RequestorMode`.

## 헷갈리는 점

- Forshaw의 말대로 "Windows에선 모든 드라이버가 파일 시스템 드라이버"다. `\Device\Xxx`를 여는 순간 그 드라이버도 `IRP_MJ_CREATE`를 받는다. 파일 시스템을 구현하지 않는 드라이버는 SFAC 규칙을 모르는 경우가 많아서 Receiver 버그가 생긴다. → [[Access mode mismatch]]
- 원문 분석에서 NTFS·FAT 같은 "진짜" 파일 시스템 드라이버는 늘 올바르게 처리했다.

## 확인 방법

- `!drvobj \FileSystem\Ntfs 2` (디스패치 테이블)
- `fltmc instances` (붙어 있는 미니필터)
