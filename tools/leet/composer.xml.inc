        <Button
            android:id="@+id/frozen_start"
            android:layout_width="0dp"
            android:layout_height="wrap_content"
            android:minHeight="48dp"
            android:visibility="gone"
            android:text="Start encrypted session"
            android:textAllCaps="false"
            android:textColor="#FFFFA45C"
            android:backgroundTint="#FF181818"
            app:layout_constraintBottom_toTopOf="@id/frozen_bar"
            app:layout_constraintStart_toStartOf="parent"
            app:layout_constraintEnd_toEndOf="parent" />
        <LinearLayout
            android:id="@+id/frozen_bar"
            android:layout_width="0dp"
            android:layout_height="wrap_content"
            android:orientation="vertical"
            android:visibility="gone"
            android:background="#101010"
            android:paddingHorizontal="12dp"
            android:importantForAutofill="noExcludeDescendants"
            app:layout_constraintBottom_toTopOf="@id/message_holder"
            app:layout_constraintStart_toStartOf="parent"
            app:layout_constraintEnd_toEndOf="parent">
            <LinearLayout android:layout_width="match_parent" android:layout_height="wrap_content"
                android:orientation="horizontal" android:gravity="center_vertical">
                <TextView android:id="@+id/frozen_status" android:layout_width="0dp"
                    android:layout_weight="1" android:layout_height="48dp" android:gravity="center_vertical"
                    android:text="Secure only  ·  Session &amp; timer" android:textColor="#FF943E"
                    android:textSize="14sp" android:textStyle="bold" android:focusable="true" />
                <TextView android:id="@+id/frozen_plain" android:layout_width="wrap_content"
                    android:layout_height="48dp" android:paddingHorizontal="8dp"
                    android:gravity="center" android:text="Use SMS" android:textColor="#CCCCCC" android:focusable="true" />
            </LinearLayout>
            <LinearLayout android:layout_width="match_parent" android:layout_height="wrap_content"
                android:orientation="horizontal" android:gravity="center_vertical">
                <EditText android:id="@+id/frozen_draft" android:layout_width="0dp"
                    android:layout_weight="1" android:layout_height="wrap_content" android:minHeight="52dp"
                    android:hint="Encrypted message" android:textColor="#FFFFFF" android:textColorHint="#BBBBBB"
                    android:maxLength="2000" android:maxLines="5" android:saveEnabled="false"
                    android:inputType="textMultiLine|textNoSuggestions" android:imeOptions="flagNoPersonalizedLearning" />
                <Button android:id="@+id/frozen_send" android:layout_width="wrap_content"
                    android:layout_height="52dp" android:text="Encrypt &amp; send" android:textAllCaps="false"
                    android:backgroundTint="#FF8730" android:textColor="#000000" />
            </LinearLayout>
        </LinearLayout>
