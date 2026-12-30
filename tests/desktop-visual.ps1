param([int]$Monitor=0)
$ErrorActionPreference='Stop'
$source=@"
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
public class LoginFixture : Form {
    [STAThread] public static int Main(){
        Application.Run(new LoginFixture());
        return Environment.ExitCode;
    }
    string[] fields={"",""};
    int active=0;
    public LoginFixture(){
        Text=Environment.GetEnvironmentVariable("LW_DESKTOP_FIXTURE");
        ClientSize=new Size(660,410);
        StartPosition=FormStartPosition.Manual;
        var area=Screen.AllScreens[$Monitor].WorkingArea;
        Location=new Point(area.X+(area.Width-Width)/2,area.Y+(area.Height-Height)/2);
        BackColor=Color.FromArgb(17,17,17);
        DoubleBuffered=true;
    }
    protected override bool ProcessDialogKey(Keys key){
        if(key==Keys.Tab){active=1-active;Invalidate();return true;}
        return base.ProcessDialogKey(key);
    }
    protected override void OnKeyPress(KeyPressEventArgs e){
        if(!char.IsControl(e.KeyChar))fields[active]+=e.KeyChar;
        Invalidate();
    }
    protected override void OnPaint(PaintEventArgs e){
        using(var font = new Font("Microsoft YaHei",19,GraphicsUnit.Pixel))
        using(var fill = new SolidBrush(Color.FromArgb(31,31,31)))
        for(int i=0;i<2;i++){
            var r=new Rectangle(85,100+i*74,380,57);
            e.Graphics.FillRectangle(fill,r);
            if(i==active)using(var brush=new LinearGradientBrush(r,Color.DodgerBlue,Color.HotPink,0f))
                using(var pen=new Pen(brush,2))e.Graphics.DrawRectangle(pen,r);
            var text=fields[i].Length==0?(i==0?"请输入账号或邮箱":"请输入密码"):(i==0?fields[i]:new string('*',fields[i].Length));
            e.Graphics.DrawString(text,font,Brushes.Gray,130,r.Y+14);
        }
        if(fields[0]=="demo@test.invalid" && fields[1]=="Demo1234!") Environment.ExitCode=42;
    }
}
"@
$build = cargo test -p litewarden --lib --no-run --message-format=json
if ($LASTEXITCODE) { throw 'Build failed' }
$test = $build | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.target.name -eq 'litewarden_lib' -and $_.executable } | Select-Object -Last 1 -ExpandProperty executable
$env:LW_DESKTOP_FIXTURE="LW-Desktop-Fixture-$([guid]::NewGuid())"
$exe=Join-Path $env:TEMP "$env:LW_DESKTOP_FIXTURE.exe"
$source | Set-Content "$exe.cs" -Encoding utf8BOM
& "$env:SystemRoot/Microsoft.NET/Framework64/v4.0.30319/csc.exe" /nologo /target:winexe "/out:$exe" "$exe.cs"
if ($LASTEXITCODE) {throw 'Fixture build failed'}
$proc=Start-Process $exe -WindowStyle Normal -PassThru
try {
    $env:LW_FIXTURE_PID=$proc.Id
    for($i=0;$i -lt 50;$i++){
        Start-Sleep -Milliseconds 150
        $proc.Refresh()
        if ($proc.MainWindowTitle -eq $env:LW_DESKTOP_FIXTURE) {break}
    }
    if ($proc.MainWindowTitle -ne $env:LW_DESKTOP_FIXTURE){throw "No test window"}
    slipwing desktop focus-window --title $env:LW_DESKTOP_FIXTURE --headed
    if ($LASTEXITCODE) {throw 'Focus failed'}
    Start-Sleep -Milliseconds 400
    & $test visual_desktop_fill --ignored --nocapture
    if ($LASTEXITCODE) {throw 'Fill failed'}
} finally {
    if (!$proc.HasExited){$null=$proc.CloseMainWindow();$null=$proc.WaitForExit(3000)}
    if ($proc.HasExited) {Remove-Item -LiteralPath $exe,"$exe.cs"}
}
if ($proc.ExitCode -ne 42) {throw 'Field readback failed'}
'Both fields verified'
