Add-Type -AssemblyName System.Drawing

function Resize-Image($sourcePath, $destPath, $width, $height) {
    $src = [System.Drawing.Bitmap]::FromFile($sourcePath)
    $dest = [System.Drawing.Bitmap]::new($width, $height)
    $g = [System.Drawing.Graphics]::FromImage($dest)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.DrawImage($src, 0, 0, $width, $height)
    $g.Dispose()
    $src.Dispose()
    
    $dir = [System.IO.Path]::GetDirectoryName($destPath)
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $dest.Save($destPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $dest.Dispose()
    Write-Host "Generated: $destPath ($width x $height)"
}

$srcLogo = (Resolve-Path 'public/logo.png').Path

# PWA icons
Resize-Image $srcLogo 'public/icons/icon-192.png' 192 192
Resize-Image $srcLogo 'public/icons/icon-512.png' 512 512
Resize-Image $srcLogo 'public/favicon.png' 64 64

# Android mipmap launcher icons
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-mdpi/ic_launcher.png' 48 48
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-mdpi/ic_launcher_round.png' 48 48
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-mdpi/ic_launcher_foreground.png' 48 48

Resize-Image $srcLogo 'android/app/src/main/res/mipmap-hdpi/ic_launcher.png' 72 72
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-hdpi/ic_launcher_round.png' 72 72
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-hdpi/ic_launcher_foreground.png' 72 72

Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xhdpi/ic_launcher.png' 96 96
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xhdpi/ic_launcher_round.png' 96 96
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xhdpi/ic_launcher_foreground.png' 96 96

Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xxhdpi/ic_launcher.png' 144 144
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xxhdpi/ic_launcher_round.png' 144 144
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xxhdpi/ic_launcher_foreground.png' 144 144

Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png' 192 192
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xxxhdpi/ic_launcher_round.png' 192 192
Resize-Image $srcLogo 'android/app/src/main/res/mipmap-xxxhdpi/ic_launcher_foreground.png' 192 192

# Android native splash drawable (centered 512x512)
Resize-Image $srcLogo 'android/app/src/main/res/drawable/splash.png' 512 512

Write-Host "All icons and native splash successfully generated!"
