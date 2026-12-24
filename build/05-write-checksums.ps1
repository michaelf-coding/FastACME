# Writes the checksums of all release files in the format read by sha256sum -c.

$sums = Get-ChildItem $Out -File |
	Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
	Sort-Object Name |
	ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)" }
[IO.File]::WriteAllText((Join-Path $Out "SHA256SUMS.txt"), ($sums -join "`n") + "`n")

Status "Checksums written"
Get-Content (Join-Path $Out "SHA256SUMS.txt")
