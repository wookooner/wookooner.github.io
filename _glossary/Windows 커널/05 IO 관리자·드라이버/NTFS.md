---
title: "NTFS"
ko: "NTFS 파일 시스템 드라이버"
kind: component
aliases: ["ntfs.sys", "NtfsEffectiveMode"]
summary: "Windows 기본 파일 시스템과 그 드라이버 ntfs.sys. 보안 설명자(ACL)·리파스 포인트·EA·대체 데이터 스트림을 지원하고, IRP_MJ_CREATE에서 SL_FORCE_ACCESS_CHECK를 제대로 처리하는 대표 사례다."
defined_in: 'C:\Windows\System32\drivers\ntfs.sys'
related: ["[[File system driver]]", "[[SL_FORCE_ACCESS_CHECK]]", "[[Reparse point]]", "[[Extended attributes]]", "[[Security descriptor]]", "[[FAT]]"]
status: draft
---

## 어떻게 쓰이나

- 파일마다 [[Security descriptor|보안 설명자]]를 두고, IRP_MJ_CREATE에서 접근 검사를 직접 한다.
- 보안 판단에는 "실효 모드"를 쓴다. `IRP_MJ_CREATE`이면서 SFAC가 켜져 있으면 UserMode, 아니면 `Irp->RequestorMode`. P0 글은 이 로직을 `NtfsEffectiveMode`라는 이름으로 보여 준다.
- [[Reparse point|리파스 포인트]](정션·마운트 포인트·심볼릭 링크), [[Extended attributes|EA]], 대체 데이터 스트림(`file.txt:stream`)도 NTFS 기능이다.

## 헷갈리는 점

- IFAC조차 없이 연 요청에는 SFAC가 생기지 않는다. 그러면 NTFS도 KernelMode로 보고 검사하지 않으므로, 그 자체로 특권 파일 접근이 될 수 있다.
- [[FAT]]에는 파일별 보안 설명자가 없다. 같은 파일 시스템 드라이버라도 검사할 대상이 다르다.

## 확인 방법

- `lm m ntfs`
- `fsutil fsinfo volumeinfo C:` 로 볼륨의 파일 시스템 확인.
