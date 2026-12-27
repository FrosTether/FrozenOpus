// FroZSine Messenger — GPL-3.0-or-later
package org.smssecure.smssecure.drop;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.*;
import android.view.*;
import android.widget.*;

public final class FrostUi {
    private FrostUi() {}
    public static final int BG=0xff0c0e12, PANEL=0xff191d24, TEXT=0xfff5f7fa,
        MUTED=0xffb5becb, ACCENT=0xffffa46b, EDGE=0xff333944;
    public static int dp(Context c,int n){return Math.round(c.getResources().getDisplayMetrics().density*n);}
    public static GradientDrawable panel(Context c,int color,int radius) {
        GradientDrawable g=new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(c,radius));
        if(color==PANEL)g.setStroke(dp(c,1),EDGE);
        return g;
    }
    public static void button(Button b,boolean primary) {
        Context c=b.getContext();
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setTextColor(primary?BG:TEXT);
        b.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        b.setLetterSpacing(0f);
        b.setElevation(0);
        b.setStateListAnimator(null);
        b.setBackgroundTintList(null);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33ffffff),
            panel(c,primary?ACCENT:PANEL,18),null));
        b.setMinHeight(dp(c,54));
        b.setPadding(dp(c,16),dp(c,12),dp(c,16),dp(c,12));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.setMargins(0,dp(c,10),0,0);
        b.setLayoutParams(lp);
    }
    public static void field(EditText v) {
        Context c=v.getContext();
        v.setBackgroundTintList(null);
        v.setBackground(panel(c,PANEL,14));
        v.setTextColor(TEXT);
        v.setTextSize(16);
        v.setHintTextColor(MUTED);
        v.setMinHeight(dp(c,54));
        v.setPadding(dp(c,14),dp(c,12),dp(c,14),dp(c,12));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin=dp(c,10);
        v.setLayoutParams(lp);
    }
    public static void mark(LinearLayout box) {
        Context c=box.getContext();
        View glyph=new View(c) {
            final Paint ink=new Paint(Paint.ANTI_ALIAS_FLAG);
            final int[] heights={8,18,32,13,25,10};
            @Override protected void onDraw(Canvas canvas) {
                float d=getWidth()/64f;
                ink.setStrokeWidth(3.5f*d);
                ink.setStrokeCap(Paint.Cap.ROUND);
                for(int i=0;i<heights.length;i++) {
                    ink.setColor(i<3?ACCENT:TEXT);
                    float x=(14.5f+7*i)*d, y=heights[i]*d*.5f;
                    canvas.drawLine(x,32*d-y,x,32*d+y,ink);
                }
            }
        };
        glyph.setBackground(panel(c,PANEL,22));
        glyph.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(c,64),dp(c,64));
        lp.bottomMargin=dp(c,14);
        box.addView(glyph,lp);
    }
}
